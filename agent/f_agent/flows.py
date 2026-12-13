"""Which connections pods make: the policy's flow records, named.

docs/observability.md, "Seeing flows". With `flow-records` on, the pods'
zone of the policy records each flow its rules admit as it opens -- the
packet whose admission makes the flow's conntrack entry; an established
flow costs nothing -- of the flows a 1-in-N hash of the tuple keeps
(`flow-sample`), at most a rate a second (fwl's `flow_records`), and
`fd` keeps the most recent, named by zone, hook, admitting rule and
endpoint (opcode 30). This module is the agent's half:

  * `Services` -- which Service a frontend (`addr:port`) is: its
    ClusterIPs, external and LoadBalancer addresses, and NodePorts on
    any node's address;
  * `explain` -- one of fd's records, with both ends named, the Service
    the client addressed (the datapath records the frontend beside the
    backend it judged), the rule that admitted it in `f-agent explain`'s
    words, and the NetworkPolicies that allowed it -- the objects behind
    the policy-table entries the rule read -- found by NetworkPolicy's
    own semantics (`oracle.Reference.allowing`);
  * `FlowWatcher` -- polls fd, keeps the recent explained flows, counts
    them for f_flows_total and f_service_flows_total, and hands them to
    an OTLP exporter when one is configured;
  * `OtlpExporter` -- each flow as an OpenTelemetry log record, OTLP/HTTP
    with the JSON encoding, POSTed to `<endpoint>/v1/logs`: no client
    library, the standard library's HTTP;
  * `cli` -- `f-agent flows`, which reads the running agent's `/flows`
    on the node (`kubectl exec ds/f -c agent -- f-agent flows`, or
    `kubectl f flows` for every node).

**Where a flow is recorded.** On the node whose pod veth admitted it: a
pod's own connection where it leaves (`tc_ingress`, the sender's veth,
after its egress policy and the destination's ingress policy were
checked), and a connection from another node or the outside where it is
delivered (`tc_egress`, the receiver's veth, after its ingress policy).
A connection between pods on two nodes is therefore recorded twice, once
on each; one between pods of one node once, by the sender. With a
sample, the same flows are kept on every node: the hash is of the tuple.
"""

import argparse
import collections
import datetime
import ipaddress
import json
import logging
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

from f_agent import docs
from f_agent import drops
from f_agent import explain as explaining
from f_agent import fdctl
from f_agent import fqdn
from f_agent import metrics
from f_agent import oracle
from f_agent import translate

LOG = logging.getLogger("f-agent")

# How many explained flows the agent keeps for `/flows`.
KEEP = 4000
# The most flows one OTLP request carries, and the most waiting to be
# sent: an endpoint that is down costs memory up to this, no more.
OTLP_BATCH = 500
OTLP_QUEUE = 5000

def parse_rate(text):
  """`flow-records` as a rate a second: "", "0" and "off" are 0, "on"
  and "1" the default (100), any other number itself."""
  text = (text or "").strip().lower()
  if text in ("", "0", "off", "false", "no"):
    return 0
  if text in ("on", "1", "true", "yes"):
    return 100
  value = int(text)
  if not 1 <= value <= 1_000_000:
    raise ValueError(f"flow-records {text!r} is not 0-1000000")
  return value

def parse_sample(text):
  """`flow-sample`: one flow in N, "" and "1" every flow."""
  text = (text or "").strip()
  if not text:
    return 1
  value = int(text)
  if not 1 <= value <= 1_000_000:
    raise ValueError(f"flow-sample {text!r} is not 1-1000000")
  return value

def _norm(address):
  try:
    return ipaddress.ip_address(address).compressed
  except ValueError:
    return address

def split_frontend(text):
  """`addr:port` or `[addr]:port` as (address, port); ("", 0) for ""."""
  if not text:
    return "", 0
  addr, _, port = text.rpartition(":")
  return _norm(addr.strip("[]")), int(port or 0)

class Services:
  """Which Service a frontend is."""

  def __init__(self, cluster=None):
    # (address, port, proto) -> (namespace, name, port name).
    self.front = {}
    # (node port, proto) -> the same; any node's address.
    self.node_ports = {}
    self.node_addresses = set()
    if cluster is None:
      return
    for node in cluster.nodes.values():
      for a in tuple(node.internal_ips) + tuple(
          getattr(node, "internal_ips6", ()) or ()):
        self.node_addresses.add(_norm(a))
    for svc in cluster.services.values():
      addrs = (tuple(svc.cluster_ips) + tuple(svc.cluster_ips6)
               + tuple(svc.external_ips) + tuple(svc.external_ips6)
               + tuple(svc.lb_ips) + tuple(svc.lb_ips6))
      for port in svc.ports:
        proto = (port.protocol or "TCP").lower()
        who = (svc.namespace, svc.name, port.name or str(port.port))
        for a in addrs:
          self.front[(_norm(a), port.port, proto)] = who
        if port.node_port:
          self.node_ports[(port.node_port, proto)] = who

  def who(self, frontend, proto):
    """{"namespace", "name", "port", "address", "node_port"} for the
    Service behind `frontend` (`addr:port`), with what it was found by;
    None for "", and a nameless one for a frontend no Service has
    (a Service gone since)."""
    if not frontend:
      return None
    addr, port = split_frontend(frontend)
    found = self.front.get((addr, port, proto))
    node_port = False
    if found is None and addr in self.node_addresses:
      found = self.node_ports.get((port, proto))
      node_port = found is not None
    ns, name, pname = found or ("", "", "")
    return {"namespace": ns, "name": name, "port": pname,
            "address": frontend, "node_port": node_port}

def _end_of(who):
  """An oracle.End for a named end."""
  if who["kind"] == "pod":
    return oracle.End(pod=f"{who['namespace']}/{who['name']}")
  if who["kind"] == "node":
    return oracle.End(ip=who["address"], node=who["name"])
  return oracle.End(ip=who["address"])

class Directory:
  """The cluster as the last pass saw it: who an address is, which
  Service a frontend, and which NetworkPolicies allow a connection."""

  def __init__(self, cluster=None, records=None):
    self.names = drops.Directory(cluster, records)
    self.services = Services(cluster)
    self.cluster = cluster

  def who(self, address):
    """drops.Directory.who."""
    return self.names.who(address)

  def allowing(self, subject, other, ptype, proto, port, family):
    """oracle.Reference.allowing for two named ends, as
    [{"policy": "ns/name", "rule": i}], None when the subject is not
    isolated (or not a pod), or "?" when the agent cannot tell."""
    if self.cluster is None or subject["kind"] != "pod":
      return None
    try:
      ref = oracle.Reference(self.cluster, family=family)
      got = ref.allowing(_end_of(subject), _end_of(other), ptype,
                         proto.upper(), port)
    except (KeyError, ValueError, TypeError):
      return "?"
    if got is None:
      return None
    ns = subject["namespace"]
    return [{"policy": f"{ns}/{name}", "rule": rule} for name, rule in got]

  def fqdn_allowing(self, subject, other, proto, port):
    """(the FQDNPolicies that select pod `subject`, the rules of theirs
    that let it send to `other` on proto/port), the rules as
    [{"kind": "FQDNPolicy", "policy": "ns/name", "rule": i, "names":
    [pattern, ...]}] -- a rule's names, as written: which of them DNS
    gave this address for is not recorded. A rule allows an address
    outside the cluster only; every selected pod may ask DNS (port 53),
    `"rule": "dns"`."""
    policies = getattr(self.cluster, "fqdn_policies", None) or {}
    if not policies or subject["kind"] != "pod":
      return [], []
    pod = self.cluster.pods.get(f"{subject['namespace']}/{subject['name']}")
    if pod is None:
      return [], []
    key = self.cluster.identity_key(pod)
    selecting, rules = [], {}
    warnings = []
    for policy in sorted(policies.values(), key=lambda p: p.key):
      spec = policy.spec if isinstance(policy.spec, dict) else {}
      if not translate.PodSel.make(
          policy.namespace, spec.get("podSelector") or {}).matches(key):
        continue
      selecting.append(policy.key)
      if port == fqdn.DNS_PORT and proto in ("tcp", "udp"):
        rules[(policy.key, "dns")] = []
      if other["kind"] != "external":
        continue
      for t in fqdn.terms_for(policy, translate.PodSel.make, warnings):
        if t.proto not in (None, proto):
          continue
        if t.port is not None and not (
            t.port <= port <= (t.end_port or t.port)):
          continue
        index = int(t.origin[1].split("[", 1)[1].rstrip("]"))
        names = rules.setdefault((policy.key, index), [])
        if t.pattern not in names:
          names.append(t.pattern)
    out = []
    for (name, rule), names in rules.items():
      entry = {"kind": "FQDNPolicy", "policy": name, "rule": rule}
      if rule != "dns":
        entry["names"] = sorted(names)
      out.append(entry)
    return selecting, out

def explain(event, directory):
  """One of fd's flow records with its ends, its Service, the rule that
  admitted it and the NetworkPolicies that allowed it.

  `policies` has a key per direction the admitting hook judged: at the
  sender's veth (`tc_ingress`) the source's egress and the
  destination's ingress, at the receiver's (`tc_egress`) the
  destination's ingress. Each is None when the pod is not isolated in
  that direction (no NetworkPolicy selects it: everything is allowed),
  else the policies with a rule that allows the flow.
  """
  src = directory.who(event.get("src", ""))
  dst = directory.who(event.get("dst", ""))
  proto = event.get("proto", "")
  service = directory.services.who(event.get("service", ""), proto)
  kind, sentence = explaining.meaning(event.get("rule", "") or "")
  hook = event.get("hook", "")
  family = event.get("family", 4) or 4
  port = event.get("dst_port", 0)
  policies = {}
  # Only the final admission is NetworkPolicy's to explain: the host's
  # rule allows the node itself, and a rule the agent did not write (a
  # FirewallPolicy's) is named by its text.
  if kind == "admit":
    if hook == "tc_ingress" and src["kind"] == "pod":
      allowed = directory.allowing(src, dst, "Egress", proto, port, family)
      # An FQDNPolicy isolates its pods for egress as a NetworkPolicy
      # does, and allows by name: the flow names it and its names.
      selecting, by_name = directory.fqdn_allowing(src, dst, proto, port)
      if selecting and allowed != "?":
        allowed = list(allowed or []) + by_name
      policies["egress"] = allowed
    if dst["kind"] == "pod":
      policies["ingress"] = directory.allowing(dst, src, "Ingress", proto,
                                               port, family)
  index = event.get("rule_index")
  return {
    "time": event.get("time_ns", 0) / 1e9,
    # The side that admitted it: the sender's veth (egress) or the
    # receiver's (ingress).
    "direction": "egress" if hook == "tc_ingress" else "ingress",
    "src": src,
    "dst": dst,
    "proto": proto,
    "family": family,
    "src_port": event.get("src_port", 0),
    "dst_port": port,
    "service": service,
    "zone": event.get("zone", ""),
    "hook": hook,
    "where": drops.where(event.get("zone", ""), hook, src, dst),
    "rule_index": index,
    "rule_id": drops.rule_id(hook, index),
    "rule": event.get("rule", ""),
    "line": event.get("line", 0),
    # The name f-l7 allowed the flow by, on a record of hook `l7`.
    "name": event.get("name", ""),
    "check": sentence,
    "kind": kind,
    "policies": policies,
    "endpoint": event.get("endpoint", ""),
    "policy_id": event.get("policy_id", 0),
    "policy_match": event.get("policy_match", "unknown"),
  }

def _end(who):
  if who["kind"] == "pod":
    return f"{who['namespace']}/{who['name']}"
  if who["kind"] == "node":
    return f"node/{who['name']}"
  return who["address"] or "?"

def _hostport(address, port):
  return f"[{address}]:{port}" if ":" in address else f"{address}:{port}"

def policy_text(p):
  """One allowing rule in words: `ns/name[i]` for a NetworkPolicy's,
  `FQDNPolicy ns/name[i] (example.com)` for an FQDNPolicy's."""
  if p.get("kind") != "FQDNPolicy":
    return f"{p['policy']}[{p['rule']}]"
  if p["rule"] == "dns":
    return f"FQDNPolicy {p['policy']} (DNS)"
  return (f"FQDNPolicy {p['policy']}[{p['rule']}] "
          f"({', '.join(p.get('names') or ())})")

def _allowed_text(direction, value):
  if value is None:
    return f"{direction} open"
  if value == "?":
    return f"{direction} ?"
  if not value:
    return f"{direction} by none"
  return f"{direction} " + ", ".join(policy_text(p) for p in value)

def format_flow(ev):
  """One explained flow as a line of `f-agent flows`."""
  when = datetime.datetime.fromtimestamp(
    ev["time"], datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
  dst = _end(ev["dst"])
  port = f":{ev['dst_port']}" if ev.get("dst_port") else ""
  svc = ""
  s = ev.get("service")
  if s:
    named = (f"{s['namespace']}/{s['name']}:{s['port']}" if s["name"]
             else "?")
    how = ", NodePort" if s.get("node_port") else ""
    svc = f" via svc {named} ({s['address']}{how})"
  allowed = "; ".join(_allowed_text(d, v)
                      for d, v in ev.get("policies", {}).items())
  if not allowed:
    allowed = ev.get("check") or ev.get("rule") or "-"
  line = f", line {ev['line']}" if ev.get("line") else ""
  rule = ("default" if ev.get("rule_index") == -1
          else ev.get("rule_index"))
  other = (f" [policy 0x{ev.get('policy_id', 0):08x}, not the running "
           "one: rule not named]"
           if ev.get("policy_match") == "differs" else "")
  named = f" name {ev['name']}" if ev.get("name") else ""
  return (f"{when}  {_end(ev['src'])} -> {dst}{port}/{ev['proto']}{svc}"
          f"{named}  allowed: {allowed}  "
          f"({ev['where']}: {ev['zone']} {ev['hook']} rule {rule}{line})"
          f"{other}")

def _label_end(who):
  return who["kind"], who["namespace"] if who["kind"] == "pod" else ""

class _Attr:
  """OTLP's AnyValue key-value list, built up."""

  def __init__(self):
    self.items = []

  def add(self, key, value):
    if value is None or value == "":
      return
    if isinstance(value, bool):
      v = {"boolValue": value}
    elif isinstance(value, int):
      v = {"intValue": str(value)}
    else:
      v = {"stringValue": str(value)}
    self.items.append({"key": key, "value": v})

def otlp_record(ev, observed_ns):
  """One explained flow as an OTLP LogRecord (JSON encoding).

  Attributes follow OpenTelemetry's general names where there is one
  (`source.address`, `destination.port`, `network.transport`,
  `network.type`) and `f.` where there is not.
  """
  a = _Attr()
  a.add("event.name", "f.flow")
  a.add("source.address", ev["src"]["address"])
  a.add("source.port", ev.get("src_port") or None)
  a.add("destination.address", ev["dst"]["address"])
  a.add("destination.port", ev.get("dst_port") or None)
  a.add("network.transport", ev.get("proto"))
  a.add("network.type", "ipv6" if ev.get("family") == 6 else "ipv4")
  for side, who in (("source", ev["src"]), ("destination", ev["dst"])):
    a.add(f"f.{side}.kind", who["kind"])
    if who["kind"] == "pod":
      a.add(f"f.{side}.namespace", who["namespace"])
      a.add(f"f.{side}.pod", who["name"])
    elif who["kind"] == "node":
      a.add(f"f.{side}.node", who["name"])
  s = ev.get("service")
  if s:
    a.add("f.service.address", s["address"])
    if s["name"]:
      a.add("f.service", f"{s['namespace']}/{s['name']}")
      a.add("f.service.port", s["port"])
  a.add("f.direction", ev.get("direction"))
  a.add("f.zone", ev.get("zone"))
  a.add("f.hook", ev.get("hook"))
  a.add("f.rule.id", ev.get("rule_id"))
  a.add("f.rule", ev.get("rule"))
  a.add("f.rule.line", ev.get("line") or None)
  a.add("f.name", ev.get("name") or None)
  a.add("f.check", ev.get("check"))
  for d, v in (ev.get("policies") or {}).items():
    if v is None:
      a.add(f"f.policies.{d}", "open")
    elif v == "?":
      a.add(f"f.policies.{d}", "?")
    else:
      a.add(f"f.policies.{d}", ", ".join(policy_text(p) for p in v))
  a.add("f.policy_match", ev.get("policy_match"))
  return {
    "timeUnixNano": str(int(ev["time"] * 1e9)),
    "observedTimeUnixNano": str(observed_ns),
    "severityNumber": 9,
    "severityText": "INFO",
    "body": {"stringValue": format_flow(ev)},
    "attributes": a.items,
  }

def _post(url, body, timeout):
  req = urllib.request.Request(
    url, data=body, method="POST",
    headers={"Content-Type": "application/json"})
  with urllib.request.urlopen(req, timeout=timeout) as r:
    return r.status

class OtlpExporter:
  """Flows to an OTLP/HTTP collector, as log records (JSON encoding).

  `endpoint` is the collector's base URL (http://collector:4318); the
  records go to its `/v1/logs`. Queued in memory up to OTLP_QUEUE and
  sent at most OTLP_BATCH a request, from the watcher's thread; a
  collector that does not answer costs the batch, counted as failed,
  and never blocks the watcher for more than `timeout`.
  """

  def __init__(self, endpoint, node="", version="", post=_post,
               timeout=5.0, clock=time.time):
    base = endpoint.rstrip("/")
    self.url = base if base.endswith("/v1/logs") else base + "/v1/logs"
    self.node = node
    self.version = version
    self._post = post
    self.timeout = timeout
    self._clock = clock
    self._queue = collections.deque(maxlen=OTLP_QUEUE)
    self.sent = 0
    self.failed = 0
    self.dropped = 0
    self._warned = 0.0

  def add(self, events):
    """Queue explained flows."""
    for ev in events:
      if len(self._queue) == self._queue.maxlen:
        self.dropped += 1
      self._queue.append(ev)

  def payload(self, events):
    """The ExportLogsServiceRequest for `events`."""
    res = _Attr()
    res.add("service.name", "f-agent")
    res.add("service.version", self.version)
    res.add("k8s.node.name", self.node)
    now = int(self._clock() * 1e9)
    return {"resourceLogs": [{
      "resource": {"attributes": res.items},
      "scopeLogs": [{
        "scope": {"name": "f.flows", "version": self.version},
        "logRecords": [otlp_record(ev, now) for ev in events]}]}]}

  def flush(self):
    """Send what is queued; the number sent."""
    done = 0
    while self._queue:
      batch = [self._queue.popleft()
               for _ in range(min(OTLP_BATCH, len(self._queue)))]
      body = json.dumps(self.payload(batch)).encode()
      try:
        status = self._post(self.url, body, self.timeout)
        ok = 200 <= status < 300
      except (OSError, urllib.error.URLError, ValueError) as exc:
        ok = False
        status = exc
      if not ok:
        self.failed += len(batch)
        now = self._clock()
        if now - self._warned > 60:
          self._warned = now
          LOG.warning("flows: OTLP export to %s failed: %s", self.url,
                      status)
        return done
      self.sent += len(batch)
      done += len(batch)
    return done

  def samples(self):
    """f_flow_export_total."""
    return [metrics.Sample("f_flow_export_total", self.sent, result="ok"),
            metrics.Sample("f_flow_export_total", self.failed,
                           result="failed"),
            metrics.Sample("f_flow_export_total", self.dropped,
                           result="dropped")]

class FlowWatcher:
  """Follows fd's flow records, explains, counts and exports them."""

  def __init__(self, fd, interval=1.0, keep=KEEP, exporter=None):
    self.fd = fd
    self.interval = interval
    self.exporter = exporter
    self._lock = threading.Lock()
    self._directory = Directory()
    self._recent = collections.deque(maxlen=keep)
    self._seq = 0
    self._since = 0
    self._counts = collections.Counter()
    self._services = collections.Counter()
    self._tally = {}
    self.enabled = False
    self.stop = threading.Event()
    self._thread = None

  def update(self, cluster, records):
    """The cluster as this pass saw it; indexed only when a flow is to
    be explained, as DropWatcher.update."""
    with self._lock:
      self._directory = (cluster, records)

  def _current(self):
    with self._lock:
      directory = self._directory
    if isinstance(directory, tuple):
      made = Directory(*directory)
      with self._lock:
        if self._directory is directory:
          self._directory = made
      directory = made
    return directory

  def poll(self):
    """Ask fd once; the number of new flows."""
    reply = self.fd.call("flows", {"since": self._since}, timeout=5.0)
    if reply.get("error"):
      raise fdctl.FdProtocolError(reply["error"])
    events = reply.get("events") or ()
    directory = self._current() if events else None
    explained = [explain(e, directory) for e in events]
    with self._lock:
      self.enabled = bool(reply.get("enabled"))
      self._tally = dict(reply.get("stats") or {})
      self._since = reply.get("next", self._since)
      for ev in explained:
        self._seq += 1
        ev["seq"] = self._seq
        self._recent.append(ev)
        skind, sns = _label_end(ev["src"])
        dkind, dns = _label_end(ev["dst"])
        s = ev.get("service")
        svc = f"{s['namespace']}/{s['name']}" if s and s["name"] else ""
        self._counts[(skind, sns, dkind, dns, svc, ev["proto"])] += 1
        if svc:
          self._services[(s["namespace"], s["name"])] += 1
    if self.exporter is not None and explained:
      self.exporter.add(explained)
    if self.exporter is not None:
      self.exporter.flush()
    return len(explained)

  def recent(self, since=0, limit=500):
    """The kept flows numbered after `since`, oldest first, and the
    number to ask from next."""
    with self._lock:
      rows = [e for e in self._recent if e["seq"] > since][:limit]
      nxt = rows[-1]["seq"] if rows else max(since, 0)
      if since > self._seq:
        rows = list(self._recent)[:limit]
        nxt = rows[-1]["seq"] if rows else 0
      return {"enabled": self.enabled, "events": rows, "next": nxt,
              "stats": dict(self._tally)}

  def samples(self):
    """f_flows_total, f_service_flows_total, f_flow_records_total and
    the exporter's f_flow_export_total."""
    with self._lock:
      counts = dict(self._counts)
      services = dict(self._services)
      tally = dict(self._tally)
      enabled = self.enabled
    out = [metrics.Sample("f_flows_total", n, source_kind=sk,
                          source_namespace=sn, destination_kind=dk,
                          destination_namespace=dn, service=svc,
                          proto=proto)
           for (sk, sn, dk, dn, svc, proto), n in sorted(counts.items())]
    out += [metrics.Sample("f_service_flows_total", n, namespace=ns,
                           service=name)
            for (ns, name), n in sorted(services.items())]
    if enabled:
      for result in ("recorded", "suppressed", "lost", "unsampled"):
        out.append(metrics.Sample("f_flow_records_total",
                                  tally.get(result, 0), result=result))
    if self.exporter is not None:
      out += self.exporter.samples()
    return out

  def route(self, path):
    """`/flows?since=N&limit=M`, for the exporter."""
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
        LOG.debug("flows: %s", exc)
      self.stop.wait(self.interval)

  def start(self):
    """Run in a thread of its own."""
    self._thread = threading.Thread(target=self.run, name="flows",
                                    daemon=True)
    self._thread.start()

  def close(self):
    """Stop the thread."""
    self.stop.set()
    if self._thread is not None:
      self._thread.join(timeout=5)

def flows_off(_path):
  """`/flows` on a node that records none."""
  return (200, '{"enabled": false, "events": [], "next": 0}\n',
          "application/json")

def fetch(url, since=0, limit=500, timeout=5.0):
  """GET the running agent's `/flows`."""
  q = urllib.parse.urlencode({"since": since, "limit": limit})
  with urllib.request.urlopen(f"{url}/flows?{q}", timeout=timeout) as r:
    return json.loads(r.read().decode())

def matches(ev, namespace="", pod="", service="", no_node=False):
  """Whether a flow touches `namespace` (either end, or its Service),
  `pod` (`name` or `ns/name`, either end) and `service` (`ns/name` or
  `name`); with `no_node`, whether it is not from a node itself (the
  kubelet's probes)."""
  if no_node and ev["src"].get("kind") == "node":
    return False
  ends = [e for e in (ev["src"], ev["dst"]) if e.get("kind") == "pod"]
  s = ev.get("service") or {}
  if namespace and not (any(e["namespace"] == namespace for e in ends)
                        or s.get("namespace") == namespace):
    return False
  if pod and not any(pod in (e["name"], f"{e['namespace']}/{e['name']}")
                     for e in ends):
    return False
  if service and service not in (s.get("name"),
                                 f"{s.get('namespace')}/{s.get('name')}"):
    return False
  return True

def cli(argv=None, out=sys.stdout, get=fetch, sleep=time.sleep):
  """`f-agent flows`: the recent connections pods on this node made."""
  ap = argparse.ArgumentParser(
    prog="f-agent flows",
    description="Recent connections admitted on this node, as they "
    "opened: both ends named, the Service the client addressed, and the "
    "rule and NetworkPolicies that allowed them. Reads the running agent "
    "(flow-records must be on).")
  ap.add_argument("-f", "--follow", action="store_true",
                  help="keep printing new flows")
  ap.add_argument("-n", "--limit", type=int, default=50,
                  help="at most this many recent flows (default 50)")
  ap.add_argument("--json", action="store_true",
                  help="one JSON object per flow")
  ap.add_argument("--namespace", default="",
                  help="only flows with a pod (or Service) in this "
                  "namespace at either end")
  ap.add_argument("--pod", default="",
                  help="only flows of this pod (name or namespace/name)")
  ap.add_argument("--service", default="",
                  help="only flows to this Service (name or "
                  "namespace/name)")
  ap.add_argument("--no-node", action="store_true",
                  help="leave out connections from a node itself (the "
                  "kubelet's probes)")
  ap.add_argument("--url", default=f"http://127.0.0.1:{metrics.DEFAULT_PORT}",
                  help="the agent's metrics endpoint")
  ap.add_argument("--interval", type=float, default=1.0)
  args = ap.parse_args(argv)
  try:
    reply = get(args.url, 0, 100000)
  except (OSError, urllib.error.URLError) as exc:
    print(f"f-agent flows: cannot reach the agent at {args.url}: {exc}",
          file=sys.stderr)
    return 2
  if not reply.get("enabled"):
    print("f-agent flows: flow records are off on this node; set "
          "flow-records: \"on\" in the f-cni-config ConfigMap ("
          + docs.url("observability.md",
                     "seeing-flows-which-connections-pods-make") + ")",
          file=sys.stderr)
    return 1

  def keep(rows):
    return [e for e in rows
            if matches(e, args.namespace, args.pod, args.service,
                       args.no_node)]

  events = keep(reply.get("events") or [])
  events = events[-args.limit:] if args.limit > 0 else events

  def show(rows):
    for e in rows:
      print(json.dumps(e, sort_keys=True) if args.json
            else format_flow(e), file=out, flush=True)

  show(events)
  since = reply.get("next", 0)
  while args.follow:
    sleep(args.interval)
    try:
      reply = get(args.url, since, 1000)
    except (OSError, urllib.error.URLError):
      continue
    show(keep(reply.get("events") or []))
    since = reply.get("next", since)
  return 0
