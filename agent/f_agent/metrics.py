"""Prometheus metrics for f on a Kubernetes node, served by f-agent.

docs/observability.md is the long form, and lists every metric below.
`fd` serves no HTTP: it answers its control socket, as it does for
`einheit-f` and the dashboard. f-agent, one per node beside it, is the
exporter. Every scrape asks `fd` afresh (status, endpoints, tables, the
policy's counters) and adds what the agent itself knows (its syncs, its
compiles, its table writes, the cluster it sees), so nothing here is a
copy that can go stale between scrapes.

The text is the Prometheus exposition format 0.0.4: a `# HELP` and a
`# TYPE` per family, one sample per line, label values escaped. Names
are stable and start with `f_`; `CATALOGUE` is the one list of them,
and the renderer refuses a sample whose name is not in it, so a metric
cannot exist without its help text and its type -- nor, through a test
that reads docs/observability.md, without its documentation.
"""

import http.server
import logging
import math
import os
import re
import socket
import threading
import time

from f_agent import fdctl

LOG = logging.getLogger("f-agent")

# The default port of the metrics endpoint. Every node runs f-agent on
# the host network, so the port is the node's: it must be one nothing
# else on a Kubernetes node binds. Not the kubelet's (10248, 10250,
# 10255), kube-proxy's (10249, 10256), the control plane's (2379-2381,
# 6443, 10257, 10259), node-exporter's (9100), CoreDNS's (9153),
# Calico's (9091, 9099) or Cilium's (9962-9965).
DEFAULT_PORT = 9890

COUNTER = "counter"
GAUGE = "gauge"

# name -> (type, help). The order is the order of the output.
CATALOGUE = {
  # -- fd ------------------------------------------------------------------
  "f_fd_up": (GAUGE, "1 when fd answered this scrape on its control "
              "socket, 0 when it did not (every other f_fd_*, f_reload_*, "
              "datapath and table series is then absent)."),
  "f_fd_info": (GAUGE, "Always 1; the labels say which fd build runs."),
  "f_fd_uptime_seconds": (GAUGE, "Seconds since fd started."),
  "f_fd_process_cpu_seconds_total": (COUNTER, "CPU time fd has used, user "
                                     "and system, in seconds."),
  "f_fd_process_resident_memory_bytes": (GAUGE, "fd's resident memory, in "
                                         "bytes."),
  "f_fd_process_virtual_memory_bytes": (GAUGE, "fd's virtual memory, in "
                                        "bytes."),
  "f_fd_process_start_time_seconds": (GAUGE, "Unix time fd started."),
  "f_fd_process_open_fds": (GAUGE, "File descriptors fd holds open."),
  "f_reloads_total": (COUNTER, "Policy loads fd attempted since it "
                      "started, by result (ok, failed). On a Kubernetes "
                      "node each is a bundle f-agent compiled."),
  "f_reload_compiles_total": (COUNTER, "fwl compiles fd ran itself "
                              "(reload from its own source), by result."),
  "f_reload_last_load_seconds": (GAUGE, "How long fd's last policy load "
                                 "took, in seconds."),
  "f_reload_last_compile_seconds": (GAUGE, "How long fd's last own "
                                    "compile took, in seconds (0 for a "
                                    "load of a bundle compiled elsewhere)."),
  "f_reload_last_success_timestamp_seconds": (
    GAUGE, "Unix time of fd's last successful policy load; 0 for none "
    "since it started."),
  "f_conntrack_entries": (GAUGE, "Flows in the conntrack table, by "
                          "family (ipv4, ipv6)."),
  "f_conntrack_evicted_total": (COUNTER, "Conntrack entries fd's sweep "
                                "has removed as idle or closed."),
  "f_nat_entries": (GAUGE, "Translations in the NAT table (masquerade, "
                    "SNAT to a remote backend), by family."),
  "f_nat_capacity": (GAUGE, "The NAT table's size, by family."),
  "f_nat_events_total": (COUNTER, "What the NAT datapath did, by event: "
                         "installed, port_reallocated, refused (a packet "
                         "dropped), table_full (refused for want of room), "
                         "denat (a reply translated back), icmp_error (an "
                         "ICMP error translated back)."),
  "f_nat_reclaimed_total": (COUNTER, "NAT translations fd's sweep "
                            "reclaimed."),
  "f_endpoints": (GAUGE, "Endpoints (pod veths, the uplink, the tunnel) "
                  "fd has attached, by zone."),
  "f_endpoint_spoofed_total": (COUNTER, "Frames an endpoint's source "
                               "check dropped, by reason: src4, src6 (a "
                               "source address the pod was not given), "
                               "arp (an ARP for another address), l2 "
                               "(neither IP nor ARP)."),
  "f_endpoint_delivery_total": (COUNTER, "Direct deliveries to a local "
                                "endpoint, by result."),
  "f_service_packets_total": (COUNTER, "Packets the Services translation "
                              "handled, by event: translated (to a "
                              "backend), selected (a backend chosen for a "
                              "new flow), no_backend, reversed (a reply "
                              "translated back), hairpin, error, filtered "
                              "(refused by loadBalancerSourceRanges or "
                              "externalTrafficPolicy: Local), moved (a "
                              "flow given another source port, its "
                              "4-tuple at the backend a live flow's), "
                              "clash (no port free: the tuple taken)."),
  "f_socket_lb_total": (COUNTER, "What the socket-level Services "
                        "programs did for the node's own sockets, by "
                        "event."),
  "f_policy_counter_packets_total": (COUNTER, "Packets counted by a "
                                     "`count <name>` rule of the running "
                                     "policy, by zone and counter."),
  "f_table_entries": (GAUGE, "Entries in each runtime table of the "
                      "running bundle, as fd holds them."),
  "f_table_capacity": (GAUGE, "Each runtime table's size."),
  # -- f-agent -------------------------------------------------------------
  "f_agent_info": (GAUGE, "Always 1; the labels say which agent runs "
                   "(version, git_sha) and how it is configured."),
  "f_agent_syncs_total": (COUNTER, "Reconciliation passes, by result "
                          "(ok, failed)."),
  "f_agent_last_sync_success_timestamp_seconds": (
    GAUGE, "Unix time of the last pass that brought fd to the cluster; 0 "
    "for none yet."),
  "f_agent_last_sync_age_seconds": (
    GAUGE, "Seconds since the last successful pass, at this scrape; "
    "absent before the first. Alert on it: the agent passes at least "
    "every few seconds."),
  "f_agent_compiles_total": (COUNTER, "Policy compiles, by result: ok, "
                             "compile_failed (fwl refused the text), "
                             "load_failed (fd refused the bundle)."),
  "f_agent_last_compile_seconds": (GAUGE, "How long the last compile "
                                   "and load took, in seconds."),
  "f_agent_table_entries_written_total": (COUNTER, "Table entries the "
                                          "agent added or removed through "
                                          "fd."),
  "f_agent_table_batches_total": (COUNTER, "Table batches the agent sent "
                                  "fd, by result (ok, failed)."),
  "f_agent_endpoint_updates_total": (COUNTER, "Endpoint attaches and "
                                     "relabels the agent asked fd for, by "
                                     "result (ok, failed)."),
  "f_agent_identities": (GAUGE, "Distinct pod identities (label sets) "
                         "the cluster's pods have, as this agent numbers "
                         "them."),
  "f_agent_pods": (GAUGE, "Pods the agent sees, by scope: cluster (every "
                   "pod with an address), node (those attached on this "
                   "node)."),
  "f_agent_network_policies": (GAUGE, "NetworkPolicies in the cluster."),
  "f_agent_selectors": (GAUGE, "Distinct selectors (pod, namespace, "
                        "ipBlock) the NetworkPolicies name; their "
                        "identities are entries of the policy tables."),
  "f_agent_policy_stale": (GAUGE, "1 while this node does not enforce the "
                           "cluster's NetworkPolicies as written -- fwl or "
                           "fd refused the translated policy, or fd "
                           "refused its tables -- and keeps enforcing "
                           "what it had; 0 when it does. Alert on it."),
  "f_agent_policy_stale_policies": (GAUGE, "NetworkPolicies not in force "
                                    "as written while "
                                    "f_agent_policy_stale is 1: created or "
                                    "changed since the last pass in force, "
                                    "or deleted and still enforced."),
  "f_agent_firewall_policies": (GAUGE, "FirewallPolicies, by state on "
                                "this node: enforced (as written), "
                                "previous (refused; the version that last "
                                "passed its checks is in force), refused "
                                "(nothing of it in force), skipped (left "
                                "out of this node's policy)."),
  "f_agent_services": (GAUGE, "Services in the cluster."),
  "f_agent_service_frontends": (GAUGE, "Service frontends (an address and "
                                "port each) in fd's tables, by family."),
  "f_agent_service_backends": (GAUGE, "Service backends in fd's tables, "
                               "by family."),
  "f_agent_service_table_size": (GAUGE, "Each Services table's size "
                                 "(max) in the policy the agent "
                                 "planned, by table."),
  "f_agent_service_table_wanted": (GAUGE, "The entries each Services "
                                   "table would hold with every Service "
                                   "in it, by table."),
  "f_agent_services_unprogrammed": (GAUGE, "Services left out of this "
                                    "node's tables because a table at "
                                    "services-max cannot hold them."),
  "f_agent_lb_pool_addresses": (GAUGE, "Addresses of each "
                                "LoadBalancerPool, by state (used, free). "
                                "Served by the node that allocates only."),
  "f_agent_lb_allocator": (GAUGE, "1 on the node that allocates "
                           "LoadBalancer addresses (the holder of the "
                           "f-lb/allocator Lease), 0 elsewhere."),
  "f_agent_lb_services_pending": (GAUGE, "LoadBalancer Services f "
                                  "allocates for that are without (all "
                                  "of) their addresses; on the node that "
                                  "allocates."),
  "f_agent_lb_announced_addresses": (GAUGE, "LoadBalancer addresses this "
                                     "node answers ARP and neighbour "
                                     "solicitations for."),
  "f_agent_lb_announcer_changes_total": (COUNTER, "Addresses this node "
                                         "started to announce (taken) or "
                                         "stopped announcing (released)."),
  "f_agent_last_sync_seconds": (GAUGE, "How long the last pass took, "
                                "in seconds: translation and table "
                                "writes, or a check at rest."),
  "f_agent_checks_total": (COUNTER, "Passes at rest that found nothing "
                           "changed and checked fd's endpoints and the "
                           "node instead of translating the cluster; "
                           "each is a successful pass in "
                           "f_agent_syncs_total too."),
  "f_agent_incremental_passes_total": (COUNTER, "Passes that translated "
                                       "only what changed (incremental "
                                       "translation) and wrote the "
                                       "tables' deltas; each is a "
                                       "successful pass in "
                                       "f_agent_syncs_total too."),
  "f_agent_full_passes_total": (COUNTER, "Passes that translated the "
                                "whole cluster rather than the change, "
                                "by reason: not_built (the first pass, or "
                                "the one after a full pass could not "
                                "build the engine), fqdn, firewall, node, "
                                "families, services_max, resize, error, "
                                "differs, off. The periodic "
                                "--full-resync and passes after a failure "
                                "are not counted here."),
  "f_agent_incremental_checks_total": (COUNTER, "Comparisons of the "
                                       "incremental translation with a "
                                       "full one, by result (equal, "
                                       "differs): at every full pass, and "
                                       "on one incremental pass in "
                                       "--verify-incremental. A differs "
                                       "is a bug; the agent then makes "
                                       "full passes until the engine is "
                                       "built again."),
  "f_agent_wireguard_peers": (GAUGE, "Other nodes this node's WireGuard "
                              "device has as peers (encryption: "
                              "wireguard); a node not yet a peer is "
                              "unreachable from this node's pods."),
  "f_agent_scrape_errors_total": (COUNTER, "Scrapes that could not read "
                                  "part of fd's state, by what (status, "
                                  "endpoints, tables, counters)."),
  # -- drop events -----------------------------------------------------------
  "f_policy_drops_total": (COUNTER, "NetworkPolicy drops this agent read "
                           "from fd's drop events, by the namespace of the "
                           "pod the refusing policy protects, the policies "
                           "isolating it (comma-separated), direction "
                           "(egress: the source's policy; ingress: the "
                           "destination's) and rule (the dropping rule of "
                           "the pods' zone, <hook>/<index>). Recorded drops "
                           "only: see f_drop_events_total for the "
                           "suppressed."),
  "f_drop_events_total": (COUNTER, "The datapath's drop-event tally since "
                          "the running policy was loaded, by result: "
                          "recorded, suppressed (past the rate), lost (the "
                          "ring was full). Present only with drop-events "
                          "on."),
  # -- flow records ----------------------------------------------------------
  "f_flows_total": (COUNTER, "Connections this agent read from fd's flow "
                    "records and named, by each end's kind (pod, node, "
                    "external) and namespace (a pod's; empty otherwise), "
                    "the Service the client addressed (namespace/name, or "
                    "empty) and proto. Recorded flows only: with "
                    "flow-sample N, about one in N; see "
                    "f_flow_records_total."),
  "f_service_flows_total": (COUNTER, "Connections to each Service among "
                            "the recorded flows, by namespace and "
                            "service."),
  "f_flow_records_total": (COUNTER, "The datapath's flow-record tally "
                           "since the running policy was loaded, by "
                           "result: recorded, suppressed (past the rate), "
                           "lost (the ring was full), unsampled (left out "
                           "by flow-sample). The four add up to every "
                           "connection the node's pod veths admitted as "
                           "new. Present only with flow-records on."),
  "f_flow_export_total": (COUNTER, "Flows sent to the OTLP endpoint "
                          "(flow-otlp-endpoint), by result: ok, failed "
                          "(the collector refused or did not answer), "
                          "dropped (the queue was full)."),
  # -- the agent's own process, by the names every exporter uses --------
  "process_cpu_seconds_total": (COUNTER, "CPU time f-agent has used, user "
                                "and system, in seconds."),
  "process_resident_memory_bytes": (GAUGE, "f-agent's resident memory, "
                                    "in bytes."),
  "process_virtual_memory_bytes": (GAUGE, "f-agent's virtual memory, in "
                                   "bytes."),
  "process_start_time_seconds": (GAUGE, "Unix time f-agent started."),
  "process_open_fds": (GAUGE, "File descriptors f-agent holds open."),
  "process_max_fds": (GAUGE, "The most file descriptors f-agent may "
                      "open."),
}

_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

def escape_label(value):
  """A label value as the exposition format quotes it."""
  return (str(value).replace("\\", "\\\\").replace("\"", "\\\"")
          .replace("\n", "\\n"))

def escape_help(text):
  """HELP text as the exposition format writes it."""
  return text.replace("\\", "\\\\").replace("\n", "\\n")

def format_value(value):
  """A sample value: integers as integers, the rest as Go reads them."""
  if isinstance(value, bool):
    return "1" if value else "0"
  if isinstance(value, int):
    return str(value)
  v = float(value)
  if math.isnan(v):
    return "NaN"
  if math.isinf(v):
    return "+Inf" if v > 0 else "-Inf"
  if v == int(v) and abs(v) < 1e15:
    return str(int(v))
  return repr(v)

class Sample:
  """One series' value: a name of CATALOGUE, its labels, a number."""

  __slots__ = ("name", "labels", "value")

  def __init__(self, name, value, **labels):
    self.name = name
    self.value = value
    self.labels = labels

  def __repr__(self):
    return f"Sample({self.name}, {self.labels}, {self.value})"

def render(samples, catalogue=None):
  """The exposition text for `samples`, in catalogue order.

  Raises ValueError for a name not in the catalogue, a malformed name
  or label, or two samples of one series.
  """
  catalogue = CATALOGUE if catalogue is None else catalogue
  by_name = {}
  for s in samples:
    if s.name not in catalogue:
      raise ValueError(f"metric {s.name!r} is not in the catalogue")
    by_name.setdefault(s.name, []).append(s)
  out = []
  for name, (kind, help_text) in catalogue.items():
    rows = by_name.get(name)
    if not rows:
      continue
    if not _NAME.match(name):
      raise ValueError(f"metric name {name!r} is not valid")
    out.append(f"# HELP {name} {escape_help(help_text)}")
    out.append(f"# TYPE {name} {kind}")
    seen = set()
    for s in rows:
      key = tuple(sorted(s.labels.items()))
      if key in seen:
        raise ValueError(f"{name}{dict(key)} appears twice")
      seen.add(key)
      for label in s.labels:
        if not _LABEL.match(label) or label.startswith("__"):
          raise ValueError(f"label name {label!r} of {name} is not valid")
      if s.labels:
        inner = ",".join(f'{k}="{escape_label(v)}"'
                         for k, v in sorted(s.labels.items()))
        out.append(f"{name}{{{inner}}} {format_value(s.value)}")
      else:
        out.append(f"{name} {format_value(s.value)}")
  return "\n".join(out) + "\n" if out else ""

# -- fd ----------------------------------------------------------------------

def _num(v):
  return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0

def fd_status_samples(st):
  """Samples from fd's `status` reply."""
  out = [Sample("f_fd_info", 1, version=st.get("fd_version", ""),
                git_sha=st.get("fd_git_sha", "")),
         Sample("f_fd_uptime_seconds", _num(st.get("uptime_s")))]
  proc = st.get("process")
  if isinstance(proc, dict):
    # An fd older than 0.15 does not say.
    for key, name in (("cpu_seconds", "cpu_seconds_total"),
                      ("resident_bytes", "resident_memory_bytes"),
                      ("virtual_bytes", "virtual_memory_bytes"),
                      ("start_time_s", "start_time_seconds")):
      out.append(Sample(f"f_fd_process_{name}", _num(proc.get(key))))
    if _num(proc.get("open_fds")) >= 0 and "open_fds" in proc:
      out.append(Sample("f_fd_process_open_fds", _num(proc["open_fds"])))
  r = st.get("reloads")
  if isinstance(r, dict):
    out += [
      Sample("f_reloads_total", _num(r.get("ok")), result="ok"),
      Sample("f_reloads_total", _num(r.get("failed")), result="failed"),
      Sample("f_reload_compiles_total",
             _num(r.get("compiles")) - _num(r.get("compile_failed")),
             result="ok"),
      Sample("f_reload_compiles_total", _num(r.get("compile_failed")),
             result="failed"),
      Sample("f_reload_last_load_seconds",
             _num(r.get("last_load_ms")) / 1000.0),
      Sample("f_reload_last_compile_seconds",
             _num(r.get("last_compile_ms")) / 1000.0),
      Sample("f_reload_last_success_timestamp_seconds",
             _num(r.get("last_ok_s"))),
    ]
  ct = st.get("conntrack")
  if isinstance(ct, dict):
    out += [Sample("f_conntrack_entries", _num(ct.get("entries")),
                   family="ipv4"),
            Sample("f_conntrack_entries", _num(ct.get("entries6")),
                   family="ipv6"),
            Sample("f_conntrack_evicted_total",
                   _num(ct.get("total_evicted")))]
  nat = st.get("nat")
  if isinstance(nat, dict) and nat.get("enabled", True):
    out += [Sample("f_nat_entries", _num(nat.get("entries")), family="ipv4"),
            Sample("f_nat_capacity", _num(nat.get("max_entries")),
                   family="ipv4")]
    if "entries6" in nat:
      out += [Sample("f_nat_entries", _num(nat.get("entries6")),
                     family="ipv6"),
              Sample("f_nat_capacity", _num(nat.get("max_entries6")),
                     family="ipv6")]
    for event in ("installed", "port_reallocated", "refused", "table_full",
                  "denat", "icmp_error"):
      if event in nat:
        out.append(Sample("f_nat_events_total", _num(nat[event]),
                          event=event))
    out.append(Sample("f_nat_reclaimed_total",
                      _num(nat.get("total_reclaimed"))))
  sock = st.get("sockets")
  if isinstance(sock, dict) and isinstance(sock.get("stats"), dict):
    for event, v in sorted(sock["stats"].items()):
      out.append(Sample("f_socket_lb_total", _num(v), event=event))
  return out

def fd_endpoint_samples(listed):
  """Samples from fd's `endpoint list` reply."""
  out = []
  zones = {z: 0 for z in listed.get("zones") or []}
  for row in listed.get("endpoints") or []:
    if row.get("present", True):
      zones[row.get("zone", "")] = zones.get(row.get("zone", ""), 0) + 1
  for zone, n in sorted(zones.items()):
    out.append(Sample("f_endpoints", n, zone=zone))
  for key, name, label in (("spoofed", "f_endpoint_spoofed_total", "reason"),
                           ("delivery", "f_endpoint_delivery_total",
                            "result"),
                           ("services", "f_service_packets_total", "event")):
    tally = listed.get(key)
    if isinstance(tally, dict):
      for k, v in sorted(tally.items()):
        out.append(Sample(name, _num(v), **{label: k}))
  return out

def fd_table_samples(listed):
  """Samples from fd's `table list` reply."""
  out = []
  for row in listed.get("tables") or []:
    name = row.get("name")
    if not name or "count" not in row:
      continue
    out.append(Sample("f_table_entries", _num(row["count"]), table=name))
    out.append(Sample("f_table_capacity", _num(row.get("max")), table=name))
  return out

def fd_counter_samples(reply):
  """Samples from fd's `counters` reply (the policy's `count` rules)."""
  out = []
  for z in reply.get("zones") or []:
    for c in z.get("counters") or []:
      if c.get("read"):
        out.append(Sample("f_policy_counter_packets_total",
                          _num(c.get("packets")), zone=z.get("zone", ""),
                          counter=c.get("name", "")))
  return out

def collect_fd(fd, stats=None, timeout=5.0):
  """Every fd sample, f_fd_up first; a part fd cannot answer is left
  out and counted in `stats` (AgentStats) when given."""
  calls = (("status", fd_status_samples, lambda: fd.call(
              "status", timeout=timeout)),
           ("endpoints", fd_endpoint_samples, lambda: fd.call(
              "endpoint_list", timeout=timeout)),
           ("tables", fd_table_samples, lambda: fd.call(
              "table_list", timeout=timeout)),
           ("counters", fd_counter_samples, lambda: fd.call(
              "fwl_counters", timeout=timeout)))
  out = []
  up = 1
  for what, convert, ask in calls:
    try:
      reply = ask()
    except fdctl.FdUnreachable:
      up = 0
      break
    except fdctl.FdProtocolError as exc:
      LOG.debug("metrics: fd's %s: %s", what, exc)
      reply = None
    if reply is None or reply.get("error"):
      if stats is not None:
        stats.inc("scrape_errors", what=what)
      continue
    out += convert(reply)
  return [Sample("f_fd_up", up)] + (out if up else [])

# -- the agent's process -----------------------------------------------------

def parse_stat(text, ticks, page, btime):
  """{cpu, rss, vsize, start} of /proc/<pid>/stat's `text`, with `ticks`
  clock ticks a second, `page`-byte pages and boot time `btime`; {} when
  it is not a stat line."""
  # The command name is in parentheses and may hold spaces or ')'.
  _head, sep, rest = text.rpartition(")")
  fields = rest.split()
  if not sep or len(fields) < 22:
    return {}
  # fields[0] is proc(5)'s field 3: field N is fields[N - 3].
  f = lambda n: float(fields[n - 3])  # noqa: E731 - a local shorthand
  return {"cpu": (f(14) + f(15)) / ticks, "rss": f(24) * page,
          "vsize": f(23), "start": btime + f(22) / ticks if btime else 0}

def _read(path):
  with open(path, encoding="utf-8") as fh:
    return fh.read()

def process_samples(proc="/proc", read=_read, listdir=os.listdir):
  """The standard process_* series for this process; [] where /proc
  cannot be read."""
  try:
    stat = parse_stat(read(f"{proc}/self/stat"), os.sysconf("SC_CLK_TCK"),
                      os.sysconf("SC_PAGE_SIZE"),
                      next((float(line.split()[1]) for line in
                            read(f"{proc}/stat").splitlines()
                            if line.startswith("btime ")), 0.0))
  except (OSError, ValueError):
    return []
  if not stat:
    return []
  out = [Sample("process_cpu_seconds_total", stat["cpu"]),
         Sample("process_resident_memory_bytes", stat["rss"]),
         Sample("process_virtual_memory_bytes", stat["vsize"]),
         Sample("process_start_time_seconds", stat["start"])]
  try:
    out.append(Sample("process_open_fds",
                      len(listdir(f"{proc}/self/fd"))))
  except OSError:
    pass
  try:
    for line in read(f"{proc}/self/limits").splitlines():
      if line.startswith("Max open files"):
        soft = line.split()[3]
        if soft.isdigit():
          out.append(Sample("process_max_fds", int(soft)))
  except OSError:
    pass
  return out

# -- the agent ---------------------------------------------------------------

class AgentStats:
  """What the agent's loop reports, read at every scrape. Thread-safe.

  Counters only go up; gauges are what the last pass saw.
  """

  def __init__(self, clock=time.time, monotonic=time.monotonic):
    self._lock = threading.Lock()
    self._counters = {}
    self._gauges = {}
    self._clock = clock
    self._mono = monotonic
    self._last_ok = None
    self._last_ok_wall = 0.0
    self.info = {}

  def inc(self, key, n=1, **labels):
    """Add `n` to counter `key` (labelled)."""
    k = (key, tuple(sorted(labels.items())))
    with self._lock:
      self._counters[k] = self._counters.get(k, 0) + n

  def set(self, key, value, **labels):
    """Set gauge `key` (labelled)."""
    k = (key, tuple(sorted(labels.items())))
    with self._lock:
      self._gauges[k] = value

  def unset(self, key, **labels):
    """Forget gauge `key` (labelled): the series ends."""
    with self._lock:
      self._gauges.pop((key, tuple(sorted(labels.items()))), None)

  def sync_ok(self):
    """A pass brought fd to the cluster."""
    self.inc("syncs", result="ok")
    with self._lock:
      self._last_ok = self._mono()
      self._last_ok_wall = self._clock()

  def last_sync_age(self):
    """Seconds since the last successful pass, or None before one."""
    with self._lock:
      last = self._last_ok
    return None if last is None else max(0.0, self._mono() - last)

  def counter(self, key, **labels):
    """A counter's value (0 when never incremented)."""
    with self._lock:
      return self._counters.get((key, tuple(sorted(labels.items()))), 0)

  def gauge(self, key, **labels):
    """A gauge's value, or None."""
    with self._lock:
      return self._gauges.get((key, tuple(sorted(labels.items()))))

  def samples(self):
    """Every agent sample."""
    with self._lock:
      counters = dict(self._counters)
      gauges = dict(self._gauges)
      last_ok, last_wall = self._last_ok, self._last_ok_wall
    out = [Sample("f_agent_info", 1, **self.info)]
    # Results that have not happened yet are still series, at zero, so a
    # rate() over them starts from the first scrape.
    for key, name, results in (
        ("syncs", "f_agent_syncs_total", ("ok", "failed")),
        ("compiles", "f_agent_compiles_total",
         ("ok", "compile_failed", "load_failed")),
        ("table_batches", "f_agent_table_batches_total", ("ok", "failed")),
        ("endpoint_updates", "f_agent_endpoint_updates_total",
         ("ok", "failed"))):
      for r in results:
        out.append(Sample(name, counters.get((key, (("result", r),)), 0),
                          result=r))
    out.append(Sample("f_agent_table_entries_written_total",
                      counters.get(("table_entries", ()), 0)))
    out.append(Sample("f_agent_checks_total",
                      counters.get(("checks", ()), 0)))
    out.append(Sample("f_agent_incremental_passes_total",
                      counters.get(("incremental_passes", ()), 0)))
    for r in ("equal", "differs"):
      out.append(Sample("f_agent_incremental_checks_total",
                        counters.get(("incremental_checks",
                                      (("result", r),)), 0), result=r))
    for (key, labels), v in sorted(counters.items()):
      if key == "scrape_errors":
        out.append(Sample("f_agent_scrape_errors_total", v, **dict(labels)))
      elif key == "full_passes":
        out.append(Sample("f_agent_full_passes_total", v, **dict(labels)))
      elif key == "lb_announcer_changes":
        out.append(Sample("f_agent_lb_announcer_changes_total", v,
                          **dict(labels)))
    out.append(Sample("f_agent_last_sync_success_timestamp_seconds",
                      last_wall))
    if last_ok is not None:
      out.append(Sample("f_agent_last_sync_age_seconds",
                        max(0.0, self._mono() - last_ok)))
    for (key, labels), v in sorted(gauges.items()):
      out.append(Sample(f"f_agent_{key}", v, **dict(labels)))
    return out

def observe_plan(stats, cluster, plan, records):
  """The gauges one pass's translation implies."""
  # Every pod identity in the plan, by number: the distinct numbers its
  # pods have, without reading every pod.
  stats.set("identities", len(plan.identities))
  stats.set("pods", len(plan.pod_idents), scope="cluster")
  stats.set("pods", len(records), scope="node")
  stats.set("network_policies", len(cluster.policies))
  stats.set("selectors", len(plan.selector_names()))
  stats.set("services", len(cluster.services))
  for family, front, back in ((4, "services", "svc_backends"),
                              (6, "services6", "svc_backends6")):
    if front in plan.tables or family == 4:
      fam = f"ipv{family}"
      stats.set("service_frontends", len(plan.tables.get(front) or ()),
                family=fam)
      stats.set("service_backends", len(plan.tables.get(back) or ()),
                family=fam)

# -- the server --------------------------------------------------------------

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

class _Handler(http.server.BaseHTTPRequestHandler):
  """GET /metrics; anything else is a 404 with a pointer."""

  server_version = "f-agent"
  protocol_version = "HTTP/1.1"

  def _send(self, code, body, ctype):
    data = body.encode()
    self.send_response(code)
    self.send_header("Content-Type", ctype)
    self.send_header("Content-Length", str(len(data)))
    self.end_headers()
    if self.command != "HEAD":
      self.wfile.write(data)

  def do_GET(self):  # noqa: N802 - the stdlib's name
    """Answer one path of the server's routes."""
    path = self.path.split("?", 1)[0]
    route = self.server.routes.get(path)
    if route is None:
      self._send(404, "f-agent serves " + ", ".join(
        sorted(self.server.routes)) + "\n", "text/plain; charset=utf-8")
      return
    try:
      code, body, ctype = route(self.path)
    except Exception as exc:  # noqa: BLE001 - a scrape must get an answer
      LOG.warning("metrics: %s failed: %s", path, exc)
      self._send(500, f"{exc}\n", "text/plain; charset=utf-8")
      return
    self._send(code, body, ctype)

  do_HEAD = do_GET  # noqa: N815 - the stdlib's name

  def log_message(self, fmt, *args):
    """Quiet: Prometheus asks every few seconds."""
    LOG.debug("metrics: " + fmt, *args)

class _Server(http.server.ThreadingHTTPServer):
  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, address, routes):
    host, _port = address
    if ":" in host:
      self.address_family = socket.AF_INET6
    self.routes = routes
    super().__init__(address, _Handler)

  def server_bind(self):
    """Take IPv4 too on an IPv6 wildcard socket."""
    if self.address_family == socket.AF_INET6:
      self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    super().server_bind()

def _wildcard():
  try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  except OSError:
    return "0.0.0.0"
  s.close()
  return "::"

class Exporter:
  """The metrics endpoint: renders fd's and the agent's samples on every
  GET /metrics. `routes` adds paths (path -> fn(full path) -> (code,
  body, content type))."""

  def __init__(self, fd, stats, extra=None, routes=None):
    self.fd = fd
    self.stats = stats
    # Callables returning more samples (the drop events' counters).
    self.extra = list(extra or ())
    self.routes = {"/metrics": self._metrics}
    self.routes.update(routes or {})
    self._server = None
    self._thread = None

  def text(self):
    """One scrape's exposition text."""
    samples = collect_fd(self.fd, self.stats) + self.stats.samples()
    for more in self.extra:
      samples += more()
    return render(samples)

  def _metrics(self, _path):
    return 200, self.text(), CONTENT_TYPE

  def start(self, port, host=None):
    """Listen on `host` (every address when None) and `port`."""
    self._server = _Server((host or _wildcard(), port), self.routes)
    self._thread = threading.Thread(target=self._server.serve_forever,
                                    name="metrics", daemon=True)
    self._thread.start()
    LOG.info("metrics: serving %s on port %d", ", ".join(
      sorted(self.routes)), self._server.server_address[1])
    return self._server.server_address[1]

  def close(self):
    """Stop serving."""
    if self._server is not None:
      self._server.shutdown()
      self._server.server_close()
      self._thread.join(timeout=5)
      self._server = None
