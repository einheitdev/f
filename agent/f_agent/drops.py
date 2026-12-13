"""Why was this dropped: the policy's drop events, with pods named.

docs/observability.md, "Seeing drops". With `drop-events` on, the pods'
zone of the policy records each packet a NetworkPolicy check drops
(fwl's `drop_events`), and `fd` keeps the most recent, named by zone,
hook, rule and endpoint (opcode 29). This module is the agent's half:

  * `Directory` -- the cluster as the last pass saw it, by address:
    which pod (or node) an address is, and which NetworkPolicies select
    a pod for a direction;
  * `explain` -- one of fd's events, with both ends named, the check
    that refused it (the sender's egress policy, or the receiver's
    ingress policy, wherever it was checked) and the policies that
    isolate the pod it protects;
  * `DropWatcher` -- polls fd, keeps the recent explained events, and
    counts them for f_policy_drops_total;
  * `cli` -- `f-agent drops`, which reads the running agent's `/drops`
    on the node (`kubectl exec ds/f -c agent -- f-agent drops`).

**Which rule.** fd names the rule (zone, hook, index, line, text) from
the running bundle, and says whether the record's policy id -- the
compilation it was written by, `drop_abi.policy_id` -- is that bundle's
(`policy_match`). The rule's check is `explain.meaning`'s, so a drop and
`f-agent explain` describe a rule in the same words.

**Which check.** The translated policy drops in three places
(translate.py, `_SITES`): the sender's veth checks the sender's egress
policy (`pkt.endpoint in iso_eg ...`) and then the destination's
ingress policy (`ident(pkt.dst_ip, ipcache) in iso_in ...`), and the
receiver's veth checks the receiver's ingress policy (`pkt.endpoint in
iso_in ...`) for every flow new to it. The rule fd names
says which: `iso_eg` is an egress check, whose subject is the source;
`iso_in` an ingress check, whose subject is the destination.

**Which policy.** NetworkPolicy has no deny: a packet is dropped because
its subject is isolated in that direction -- some policy selects it --
and none of the policies that select it allow the packet. The policies
named are those selecting the subject for the direction; the drop is
theirs collectively.

**A drop by name** (hook `l7`) is f-l7's: a pod's connection that only
an FQDNPolicy reading the SNI admitted, whose TLS ClientHello named
none of the names of the FQDNPolicies with `tls` that select the pod
(fqdn.py, "The name the connection says"). fd's event carries the
name (`name`, "" when the connection said none); its subject is the
sending pod, and the policies named are those FQDNPolicies.

**A FirewallPolicy's drop** is its own: the agent writes a comment
naming the policy and its rule above every rule it embeds
(firewall.comment), so the line fd names is read back in the running
bundle's text (`firewall_of`), as `f-agent explain` reads it. Such a
drop is direction `firewall`, names the policy, its rule as written
and the learned tables the rule reads (a ban's), and its subject is the
pod whose veth dropped it. A FirewallPolicy's drop by name (hook `l7`)
is named the same way (fd names f-l7's rule from the pods'
@tc_ingress, where the comment is), and carries the name too.

**Which text.** The line is read in the text of the compilation the
record names (its `policy_id`, the first 32 bits of the text's
SHA-256), not in whatever `current` names when the watcher polls: fd
runs a new bundle before it moves `current` to it, and a record of the
last bundle can be polled after `current` moved on, so in either window
the line would be read in another text and the FirewallPolicy's drop
left unnamed. The watcher keeps the texts it has read by policy id and
looks a missing one up among the kept bundles (`text_of_policy`).
"""

import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import logging
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from f_agent import docs
from f_agent import explain as explaining
from f_agent import fdctl
from f_agent import firewall
from f_agent import fqdn
from f_agent import identity as ids
from f_agent import labels
from f_agent import metrics
from f_agent import translate

LOG = logging.getLogger("f-agent")

# How many explained events the agent keeps for `/drops`.
KEEP = 2000
# The policy texts a DropWatcher keeps by id: the running one and those
# just before it, whose records can still be polled.
TEXTS_KEPT = 4

# The checks whose subject is the pod whose veth dropped the packet.
_ENDPOINT_CHECKS = ("drop if pkt.endpoint in iso_eg",
                    "drop if pkt.endpoint in iso_in")
# A drop by name (hook `l7`): its check.
SNI_CHECK = ("the name the connection says (its TLS SNI) is none of "
             "those its FQDNPolicies with tls allow")
# A drop of a pod on `init` (explain): its check and its metric label.
INIT_CHECK = ("f's isolation of a new pod, until the agent has labelled "
              "it (init)")
INIT_LABEL = "init"

def parse_rate(text):
  """`drop-events` as a rate a second: "", "0" and "off" are 0, "on"
  and "1" the default (100), any other number itself."""
  text = (text or "").strip().lower()
  if text in ("", "0", "off", "false", "no"):
    return 0
  if text in ("on", "1", "true", "yes"):
    return 100
  value = int(text)
  if not 1 <= value <= 1_000_000:
    raise ValueError(f"drop-events {text!r} is not 0-1000000")
  return value

def _norm(address):
  try:
    return ipaddress.ip_address(address).compressed
  except ValueError:
    return address

class Directory:
  """Who an address is, and which policies select a pod."""

  def __init__(self, cluster=None, records=None):
    self.by_address = {}
    self.by_endpoint = {}
    self.pods = {}
    self.policies = {}
    self.fqdn = {}
    if cluster is None:
      return
    for pod in cluster.pods.values():
      if pod.host_network:
        continue
      self.pods[pod.key] = pod
      for a in (pod.ip, pod.ip6):
        if a:
          self.by_address[_norm(a)] = ("pod", pod.namespace, pod.name)
    for node in cluster.nodes.values():
      for a in tuple(node.internal_ips) + tuple(
          getattr(node, "internal_ips6", ()) or ()):
        self.by_address.setdefault(_norm(a), ("node", "", node.name))
    for rec in (records or {}).values():
      ns, name = rec.get("namespace"), rec.get("pod")
      if ns and name:
        self.by_endpoint[rec.get("hostInterface")] = (ns, name)
        for key in ("address", "address6"):
          if rec.get(key):
            self.by_address.setdefault(_norm(rec[key]), ("pod", ns, name))
    for policy in cluster.policies.values():
      self.policies.setdefault(policy.namespace, []).append(policy)
    # An FQDNPolicy isolates the pods it selects for egress, as an
    # egress NetworkPolicy does (fqdn.py).
    for policy in (getattr(cluster, "fqdn_policies", None) or {}).values():
      self.fqdn.setdefault(policy.namespace, []).append(policy)

  def who(self, address):
    """{"kind": pod|node|external, "namespace", "name", "address"}."""
    kind, ns, name = self.by_address.get(_norm(address),
                                         ("external", "", ""))
    return {"kind": kind, "namespace": ns, "name": name,
            "address": address}

  def selecting(self, namespace, name, direction):
    """The names of the policies isolating pod `namespace/name` in
    `direction` ("Ingress" or "Egress"), sorted: the NetworkPolicies',
    then for egress the FQDNPolicies', each as `FQDNPolicy <name>`."""
    pod = self.pods.get(f"{namespace}/{name}")
    if pod is None:
      return []
    out = []
    for policy in self.policies.get(namespace, ()):
      if direction not in translate.policy_types(policy.spec):
        continue
      if _selects(policy.spec, pod):
        out.append(policy.name)
    fqdns = []
    if direction == "Egress":
      fqdns = [f"FQDNPolicy {p.name}" for p in self.fqdn.get(namespace, ())
               if _selects(p.spec, pod)]
    return sorted(out) + sorted(fqdns)

  def reading_sni(self, namespace, name):
    """The FQDNPolicies with `tls` selecting pod `namespace/name`, each
    as `FQDNPolicy <name>`, sorted: those a drop by name is theirs."""
    pod = self.pods.get(f"{namespace}/{name}")
    if pod is None:
      return []
    return sorted(f"FQDNPolicy {p.name}"
                  for p in self.fqdn.get(namespace, ())
                  if _selects(p.spec, pod) and any(fqdn.tls_of(p, [])))

def _selects(spec, pod):
  """Whether a policy's podSelector selects `pod`; a selector the API
  should have refused selects nothing."""
  try:
    return labels.matches(spec.get("podSelector") or {}, pod.labels)
  except labels.SelectorError:
    return False

def direction_of(rule):
  """"egress", "ingress", or "" from the rule text fd named."""
  if "iso_eg" in rule:
    return "egress"
  if "iso_in" in rule:
    return "ingress"
  return ""

_TABLE_RE = re.compile(r"^table (\S+) \{$")

def learned_tables(lines, prefix):
  """{node's table name: the policy's own} of the learned tables (a
  `ttl`) a FirewallPolicy declares in the node's policy text, from the
  declarations the agent writes (firewall.Embedded.declarations)."""
  out = {}
  for i, line in enumerate(lines):
    m = _TABLE_RE.match(line.strip())
    if m is None or not m.group(1).startswith(prefix + "_"):
      continue
    for body in lines[i + 1:i + 8]:
      body = body.strip()
      if body == "}":
        break
      if body.startswith("ttl"):
        out[m.group(1)] = m.group(1)[len(prefix) + 1:]
        break
  return out

def firewall_of(lines, line, rule=""):
  """The FirewallPolicy rule at `line` (1-based) of the node's policy
  text: {policy, index, line, text, learned} -- `learned` the policy's
  learned tables the rule reads, by the names the policy gave them --
  or None for a rule that is not a FirewallPolicy's."""
  fw = firewall.origin(lines, line)
  if fw is None:
    return None
  emitted = " ".join(t for t in (rule, lines[line - 1] if line <= len(lines)
                                 else "") if t)
  learned = learned_tables(lines, firewall.prefix_for(fw["policy"]))
  fw["learned"] = sorted(short for name, short in learned.items()
                         if re.search(rf"\b{re.escape(name)}\b", emitted))
  return fw

def explain(event, directory, lines=None):
  """One of fd's drop events with its ends, its check and its policies.

  `subject` is the pod the refusing policy protects: the source for an
  egress check, the destination for an ingress one, else the pod whose
  veth the program ran on. `lines`, the running bundle's policy text,
  names a FirewallPolicy's drop (`firewall_of`).
  """
  src = directory.who(event.get("src", ""))
  dst = directory.who(event.get("dst", ""))
  l7 = event.get("hook") == "l7"
  by_name = l7
  direction = "egress" if by_name else direction_of(event.get("rule", ""))
  fw = None
  if (lines and event.get("line")
      and event.get("policy_match") != "differs"):
    fw = firewall_of(lines, event["line"], event.get("rule", ""))
  if fw is not None:
    direction = ""
    by_name = False
  if direction == "egress" or (fw is not None and l7):
    # A drop by name is of what the sending pod sent, whoever's rule.
    subject = src
  elif direction == "ingress":
    subject = dst
  else:
    subject = {}
  # The pod whose veth the program ran on.
  ns, name = directory.by_endpoint.get(event.get("endpoint"), ("", ""))
  by_veth = {"kind": "pod" if name else "", "namespace": ns, "name": name}
  if subject.get("kind") != "pod":
    # An address no pod has (a multicast destination, a link-local
    # source): the pod is the veth's.
    subject = by_veth
  # A pod f-cni attached that the agent had not labelled yet: `init`,
  # isolated both ways by f itself, not by any policy (translate.py,
  # "Identities"). fd's record carries the endpoint's identity as it
  # was when the packet was dropped, which is the subject's when the
  # check is of the endpoint (the sender's egress, the receiver's
  # ingress) -- not at the sender's check of the destination.
  init = (fw is None and event.get("ident") == ids.INIT
          and (event.get("rule") or "").startswith(_ENDPOINT_CHECKS))
  policies = []
  if subject.get("kind") == "pod" and by_name:
    policies = directory.reading_sni(subject["namespace"], subject["name"])
  elif subject.get("kind") == "pod" and direction and not init:
    policies = directory.selecting(subject["namespace"], subject["name"],
                                   direction.capitalize())
  index = event.get("rule_index")
  kind, sentence = explaining.meaning(event.get("rule", "") or "")
  if by_name:
    kind = "egress"
    sentence = SNI_CHECK
  if fw is not None:
    policies = [fw["policy"]]
    sentence = f"FirewallPolicy {fw['policy']} rule {fw['index']}"
  if init:
    sentence = INIT_CHECK
  ev = {
    "time": event.get("time_ns", 0) / 1e9,
    "direction": "firewall" if fw is not None else (direction or "other"),
    "src": src,
    "dst": dst,
    "proto": event.get("proto", ""),
    "src_port": event.get("src_port", 0),
    "dst_port": event.get("dst_port", 0),
    "namespace": subject.get("namespace", ""),
    "pod": subject.get("name", ""),
    "policies": policies,
    "zone": event.get("zone", ""),
    "hook": event.get("hook", ""),
    "where": where(event.get("zone", ""), event.get("hook", ""), src, dst,
                   by_veth),
    "rule_index": index,
    "line": event.get("line", 0),
    "endpoint": event.get("endpoint", ""),
    # The rule id: which rule of the pods' zone dropped it. Bounded by
    # the policy text, which is the same for any number of
    # NetworkPolicies: a handful of values.
    "rule_id": rule_id(event.get("hook", ""), index),
    "rule": event.get("rule", ""),
    "check": sentence if fw is not None or init or kind in (
      "egress", "ingress", "ingress_at_sender") else "",
    "init": init,
    # Which compilation the rule index is of (drop_abi.policy_id), and
    # whether it is the one running: `differs` and the rule is not
    # named, because the running policy's rule of that index is another.
    "policy_id": event.get("policy_id", 0),
    "policy_match": event.get("policy_match", "unknown"),
  }
  if l7:
    # The name the connection said ("" for none), as fd's event has it.
    ev["name"] = event.get("name", "") or ""
  if fw is not None:
    ev["firewall"] = fw
  return ev

def where(zone, hook, src, dst, by_veth=None):
  """The hook a record names, said from the packet's way: `sent by
  web/fe` for a pod veth's tc_ingress, `delivered to db/pg` for its
  tc_egress (explain.hook_words). When that end is no pod's address (a
  link-local source, a multicast destination), the pod is the veth's,
  `by_veth`."""
  pod = None
  end = src if hook == "tc_ingress" else dst
  if hook in ("tc_ingress", "tc_egress"):
    if end.get("kind") == "pod":
      pod = _end(end)
    elif by_veth and by_veth.get("kind") == "pod":
      pod = _end(by_veth)
  return explaining.hook_words(zone, hook, None, pod)

def rule_id(hook, index):
  """`<hook>/<index>`, or `<hook>/default` for the block's default."""
  if index is None:
    return f"{hook}/?"
  return f"{hook}/{'default' if index == -1 else index}"

def _end(who):
  if who["kind"] == "pod":
    return f"{who['namespace']}/{who['name']}"
  if who["kind"] == "node":
    return f"node/{who['name']}"
  return who["address"] or "?"

def refused_by(ev):
  """Who refused it: the FirewallPolicy and its rule as written (with
  the learned tables it reads), or the NetworkPolicies isolating the
  pod."""
  fw = ev.get("firewall")
  if fw:
    text = f"FirewallPolicy {fw['policy']} rule {fw['index']}"
    if fw.get("text"):
      text += f" ({fw['text']}"
      if fw.get("learned"):
        text += "; learned table " + ", ".join(fw["learned"])
      text += ")"
    return text
  if ev.get("init"):
    pod = (f"{ev['namespace']}/{ev['pod']}" if ev.get("pod")
           else "a new pod")
    return f"init: {pod} not yet labelled"
  by = ",".join(ev["policies"]) or "-"
  return f"policy {ev['namespace'] or '-'}/{by}"

def name_words(ev):
  """` name <sni>` of a drop by name (` no name` when the connection
  said none), "" for any other drop."""
  if "name" not in ev:
    return ""
  return f" name {ev['name']}" if ev["name"] else " no name"

def policy_label(ev):
  """f_policy_drops_total's `policy`: the policies, comma-separated, or
  `init` for a pod not yet labelled."""
  return INIT_LABEL if ev.get("init") else ",".join(ev["policies"])

def format_event(ev):
  """One explained event as a line of `f-agent drops`."""
  when = datetime.datetime.fromtimestamp(
    ev["time"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  port = (f":{ev['dst_port']}" if ev.get("dst_port") else "")
  line = f", line {ev['line']}" if ev.get("line") else ""
  other = (f" [policy 0x{ev.get('policy_id', 0):08x}, not the running "
           "one: rule not named]"
           if ev.get("policy_match") == "differs" else "")
  return (f"{when}  {ev['direction']:<8} {_end(ev['src'])} -> "
          f"{_end(ev['dst'])}{port}/{ev['proto']}{name_words(ev)}  "
          f"{refused_by(ev)}  "
          f"({ev['where']}: {ev['zone']} {ev['hook']} rule "
          f"{ev['rule_index']}{line})"
          f"{other}")

class DropWatcher:
  """Follows fd's drop events, explains and counts them."""

  def __init__(self, fd, interval=1.0, keep=KEEP,
               clock=time.monotonic, source=None, source_of=None):
    self.fd = fd
    # () -> (bundle version, policy text) of what fd runs, or None:
    # how a FirewallPolicy's drop is named (`firewall_of`).
    self.source = source
    # policy id -> the text of that compilation, or None: a record of a
    # bundle other than the one `source` reads (module doc, "Which
    # text").
    self.source_of = source_of
    self._lines = (None, None)
    # policy id -> lines, the texts read, most recent last.
    self._by_id = collections.OrderedDict()
    self.interval = interval
    self._lock = threading.Lock()
    self._directory = Directory()
    self._recent = collections.deque(maxlen=keep)
    self._seq = 0
    self._since = 0
    self._counts = collections.Counter()
    self._tally = {}
    self.enabled = False
    self._clock = clock
    self.stop = threading.Event()
    self._thread = None

  def update(self, cluster, records):
    """The cluster as this pass saw it (Agent.once). Kept as it is and
    indexed only when an event is to be explained: a pass at every
    change must not cost a walk of every pod in the cluster."""
    with self._lock:
      self._directory = (cluster, records)

  def _current(self):
    """The Directory of the last pass's cluster, made on first use."""
    with self._lock:
      directory = self._directory
    if isinstance(directory, tuple):
      made = Directory(*directory)
      with self._lock:
        if self._directory is directory:
          self._directory = made
      directory = made
    return directory

  def _text(self):
    """The running bundle's policy text as lines, read again only when
    the bundle changed; None when there is none to read."""
    if self.source is None:
      return None
    try:
      version, text = self.source()
    except (OSError, ValueError):
      return None
    if self._lines[0] != version:
      self._lines = (version, text.split("\n"))
      self._keep(policy_id_of(text), self._lines[1])
    return self._lines[1]

  def _keep(self, policy_id, lines):
    self._by_id[policy_id] = lines
    self._by_id.move_to_end(policy_id)
    while len(self._by_id) > TEXTS_KEPT:
      self._by_id.popitem(last=False)

  def _text_for(self, event, running):
    """The lines of the text `event`'s record was written by: `running`
    (the text `current` names now) when that is it or the record says
    no id, else the text of its id, read once; `running` when there is
    none to find."""
    pid = event.get("policy_id") or 0
    if not pid or pid not in self._by_id and self.source_of is None:
      return running
    if pid not in self._by_id:
      try:
        text = self.source_of(pid)
      except (OSError, ValueError):
        text = None
      if text is None:
        return running
      self._keep(pid, text.split("\n"))
    return self._by_id[pid]

  def poll(self):
    """Ask fd once; the number of new events."""
    reply = self.fd.call("drops", {"since": self._since}, timeout=5.0)
    if reply.get("error"):
      raise fdctl.FdProtocolError(reply["error"])
    events = reply.get("events") or ()
    directory = self._current() if events else None
    lines = self._text() if events else None
    explained = [explain(e, directory, self._text_for(e, lines)
                         if lines is not None else None)
                 for e in events]
    with self._lock:
      self.enabled = bool(reply.get("enabled"))
      self._tally = dict(reply.get("stats") or {})
      self._since = reply.get("next", self._since)
      for ev in explained:
        self._seq += 1
        ev["seq"] = self._seq
        self._recent.append(ev)
        self._counts[(ev["namespace"], policy_label(ev),
                      ev["direction"], ev["rule_id"])] += 1
    return len(explained)

  def recent(self, since=0, limit=500):
    """The kept events numbered after `since`, oldest first, and the
    number to ask from next."""
    with self._lock:
      rows = [e for e in self._recent if e["seq"] > since][:limit]
      nxt = rows[-1]["seq"] if rows else max(since, 0)
      if since > self._seq:
        rows = list(self._recent)[:limit]
        nxt = rows[-1]["seq"] if rows else 0
      return {"enabled": self.enabled, "events": rows, "next": nxt}

  def samples(self):
    """f_policy_drops_total and f_drop_events_total."""
    with self._lock:
      counts = dict(self._counts)
      tally = dict(self._tally)
      enabled = self.enabled
    out = [metrics.Sample("f_policy_drops_total", n, namespace=ns,
                          policy=pol, direction=d, rule=r)
           for (ns, pol, d, r), n in sorted(counts.items())]
    if enabled:
      for result in ("recorded", "suppressed", "lost"):
        out.append(metrics.Sample("f_drop_events_total",
                                  tally.get(result, 0), result=result))
    return out

  def route(self, path):
    """`/drops?since=N&limit=M`, for the exporter."""
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(path).query)
    since = int((query.get("since") or ["0"])[0])
    limit = int((query.get("limit") or ["500"])[0])
    return (200, json.dumps(self.recent(since, limit)) + "\n",
            "application/json")

  def run(self):
    """Poll until stopped. fd's absence is waited out quietly."""
    while not self.stop.is_set():
      try:
        self.poll()
      except fdctl.FdUnreachable:
        pass
      except Exception as exc:  # noqa: BLE001 - the watcher must go on
        LOG.debug("drops: %s", exc)
      self.stop.wait(self.interval)

  def start(self):
    """Run in a thread of its own."""
    self._thread = threading.Thread(target=self.run, name="drops",
                                    daemon=True)
    self._thread.start()

  def close(self):
    """Stop the thread."""
    self.stop.set()
    if self._thread is not None:
      self._thread.join(timeout=5)

def policy_id_of(text):
  """The policy id of policy text `text`: the first 32 bits of its
  SHA-256, as fwl stamps a compilation (drop_abi.policy_id_of)."""
  return int(hashlib.sha256(text.encode("utf-8")).hexdigest()[:8], 16)

def text_of_policy(compiled_dir, state_dir, policy_id):
  """The policy text of the kept bundle compiled with id `policy_id`,
  or None: each bundle's manifest says its source's SHA-256 and where
  it was (else the agent's `<state_dir>/policy/<version>.fw`), and the
  text read must still have that id."""
  try:
    versions = sorted(os.listdir(compiled_dir))
  except OSError:
    return None
  for version in versions:
    path = os.path.join(compiled_dir, version)
    if version.startswith(".") or os.path.islink(path):
      continue
    try:
      with open(os.path.join(path, "manifest.json"),
                encoding="utf-8") as fh:
        src = json.load(fh).get("policy_source") or {}
    except (OSError, ValueError, AttributeError):
      continue
    digest = src.get("sha256") or ""
    if not digest or int(digest[:8], 16) != policy_id:
      continue
    for source in (src.get("path"),
                   os.path.join(state_dir, "policy", f"{version}.fw")):
      try:
        with open(source or "", encoding="utf-8") as fh:
          text = fh.read()
      except OSError:
        continue
      if policy_id_of(text) == policy_id:
        return text
  return None

def running_text(compiled_dir, state_dir):
  """(version, policy text) of the bundle fd runs (explain's
  running_source), for DropWatcher's `source`."""
  version, _manifest, text = explaining.running_source(compiled_dir,
                                                       state_dir)
  return version, text

def fetch(url, since=0, limit=500, timeout=5.0):
  """GET the running agent's `/drops`."""
  q = urllib.parse.urlencode({"since": since, "limit": limit})
  with urllib.request.urlopen(f"{url}/drops?{q}", timeout=timeout) as r:
    return json.loads(r.read().decode())

def cli(argv=None, out=sys.stdout, get=fetch, sleep=time.sleep):
  """`f-agent drops`: the recent policy drops on this node."""
  ap = argparse.ArgumentParser(
    prog="f-agent drops",
    description="Recent policy drops on this node, with the pods on "
    "both ends and what refused them: the NetworkPolicies that isolate "
    "the refused pod, or the FirewallPolicy and its rule. Reads the "
    "running agent (drop-events must be on).")
  ap.add_argument("-f", "--follow", action="store_true",
                  help="keep printing new drops")
  ap.add_argument("-n", "--limit", type=int, default=50,
                  help="at most this many recent drops (default 50)")
  ap.add_argument("--json", action="store_true",
                  help="one JSON object per drop")
  ap.add_argument("--namespace", default="",
                  help="only drops whose refused pod is in this namespace")
  ap.add_argument("--url", default=f"http://127.0.0.1:{metrics.DEFAULT_PORT}",
                  help="the agent's metrics endpoint")
  ap.add_argument("--interval", type=float, default=1.0)
  args = ap.parse_args(argv)
  try:
    reply = get(args.url, 0, 100000)
  except (OSError, urllib.error.URLError) as exc:
    print(f"f-agent drops: cannot reach the agent at {args.url}: {exc}",
          file=sys.stderr)
    return 2
  if not reply.get("enabled"):
    print("f-agent drops: drop events are off on this node; set "
          "drop-events: \"on\" in the f-cni-config ConfigMap ("
          + docs.url("observability.md",
                     "seeing-drops-why-was-this-dropped") + ")",
          file=sys.stderr)
    return 1
  events = reply.get("events") or []
  if args.namespace:
    events = [e for e in events if e.get("namespace") == args.namespace]
  events = events[-args.limit:] if args.limit > 0 else events

  def show(rows):
    for e in rows:
      if args.namespace and e.get("namespace") != args.namespace:
        continue
      print(json.dumps(e, sort_keys=True) if args.json
            else format_event(e), file=out, flush=True)

  show(events)
  since = reply.get("next", 0)
  while args.follow:
    sleep(args.interval)
    try:
      reply = get(args.url, since, 1000)
    except (OSError, urllib.error.URLError):
      continue
    show(reply.get("events") or [])
    since = reply.get("next", since)
  return 0
