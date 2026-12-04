#!/usr/bin/env python3
"""f-agent's control plane against cluster size: kind plus kwok.

Every f-agent watches the whole cluster -- every pod, node, Service,
EndpointSlice and policy -- although only its own node's pods are
local, so its cost grows with the cluster. This measures that growth on
one machine: a kind cluster of two real nodes running f, and kwok
(sigs.k8s.io/kwok) registering fake nodes and pods in the same API
server. The fake ones run nothing; the agents see them exactly as they
see real ones.

  kwok_scale.py up      create the kind cluster, load the images, deploy
                        f (encryption: wireguard), start kwok
  kwok_scale.py run     grow the cluster step by step and measure the
                        worker's agent at each step (--steps, --out)
  kwok_scale.py down    stop kwok and delete the cluster
  kwok_scale.py report  print the tables of a results file

The workload per fake node is `PODS_PER_NODE` pods; every `REPLICAS`
pods are one Deployment-like label set (an identity) with one Service;
every `DEPLOYMENTS_PER_NS` label sets share a namespace, which has one
NetworkPolicy admitting the namespace's own pods. Each fake node
publishes a WireGuard key and endpoint, so the real nodes' WireGuard
devices have a peer for every one. The fake nodes' addresses are in
100.64.0.0/10, blackholed inside the kind nodes, so nothing the agents
or WireGuard send to them leaves a kind node.

At each step, on the worker's agent: CPU and memory at rest and while
pods churn across the fake nodes; how long a new Service, a backend
change, a NetworkPolicy and a joining node take to be in force on the
worker; its tables against their sizes; its passes; and what one agent
reads from the API server, from which what N agents would cost the API
server is estimated.

Never touches the machine's own network: everything the agents do is
inside kind's node containers. Standard library only.
"""

import argparse
import base64
import concurrent.futures
import datetime
import hashlib
import http.client
import ipaddress
import json
import os
import pathlib
import random
import re
import signal
import ssl
import statistics
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request

REPO = pathlib.Path(__file__).resolve().parents[2]
HERE = pathlib.Path(__file__).resolve().parent
AGNHOST = "registry.k8s.io/e2e-test-images/agnhost:2.53"
CLUSTER = "kwok-scale"
PROBE_NS = "kwprobe"
FAKE_LABEL = "type"
FAKE_VALUE = "kwok"
FAKE_TAINT = "kwok.x-k8s.io/node"
PODS_PER_NODE = 30
REPLICAS = 10
DEPLOYMENTS_PER_NS = 30
APP_PORT = 8080
PROBE_PORT = 9376
METRICS_PORT = 9890
# The cluster's pod range: a /24 per node, 32,768 of them. The fake
# nodes' podCIDRs start at FAKE_CIDR_OFFSET, past the real nodes'.
POD_SUBNET = "10.128.0.0/9"
SERVICE_SUBNET = "10.96.0.0/16"
FAKE_CIDR_OFFSET = 64
# The fake nodes' InternalIPs and WireGuard endpoints: blackholed in the
# kind nodes.
FAKE_NODE_NET = "100.64.0.0/10"
WG_PORT = 51871
WG_KEY_ANNOTATION = "f.einheit.dev/wireguard-public-key"
WG_ENDPOINT_ANNOTATION = "f.einheit.dev/wireguard-endpoint"
# What the agent watches (agent/f_agent/agent.py RESOURCES).
WATCHED = (
    ("pods", "/api/v1/pods"),
    ("namespaces", "/api/v1/namespaces"),
    ("networkpolicies", "/apis/networking.k8s.io/v1/networkpolicies"),
    ("nodes", "/api/v1/nodes"),
    ("services", "/api/v1/services"),
    ("endpointslices", "/apis/discovery.k8s.io/v1/endpointslices"),
    # The identity numbering, one object by name (f-agent since it is
    # watched rather than read every 10 s).
    ("identities", "/api/v1/namespaces/kube-system/configmaps?"
     "fieldSelector=metadata.name%3Df-identities"),
)
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: "none"
  podSubnet: {pod_subnet}
  serviceSubnet: {service_subnet}
kubeadmConfigPatches:
  - |
    kind: ClusterConfiguration
    etcd:
      local:
        extraArgs:
          - name: quota-backend-bytes
            value: "8589934592"
    apiServer:
      extraArgs:
        - name: max-requests-inflight
          value: "2000"
        - name: max-mutating-requests-inflight
          value: "1000"
    controllerManager:
      extraArgs:
        - name: kube-api-qps
          value: "500"
        - name: kube-api-burst
          value: "1000"
        - name: node-cidr-mask-size
          value: "24"
nodes:
  - role: control-plane
  - role: worker
"""
KWOK_CONFIG = """apiVersion: config.kwok.x-k8s.io/v1alpha1
kind: KwokConfiguration
options:
  manageNodesWithLabelSelector: {label}={value}
  nodeLeaseDurationSeconds: 40
  nodeLeaseParallelism: 32
  nodePlayStageParallelism: 32
  podPlayStageParallelism: 32
"""
AGENT_GAUGES = (
    "f_agent_identities", "f_agent_pods", "f_agent_network_policies",
    "f_agent_services", "f_agent_service_frontends",
    "f_agent_service_backends", "f_agent_services_unprogrammed",
    "f_agent_last_sync_seconds", "f_agent_wireguard_peers",
    "f_agent_policy_stale", "f_agent_policy_stale_policies",
    "f_agent_syncs_total", "f_agent_compiles_total",
    "f_agent_table_entries_written_total", "f_agent_table_batches_total",
    "f_agent_selectors", "f_agent_checks_total",
    # Incremental translation (agent/f_agent/incremental.py).
    "f_agent_incremental_passes_total", "f_agent_full_passes_total",
    "f_agent_incremental_checks_total",
)
SYNC_LINE = re.compile(
    r"sync: (COMPILED|no compile), (\d+) table entries written, (\d+) "
    r"endpoints relabelled, (\d+) of (\d+) Services planned, (\d+) ms")

# --- Pure parts: the workload ------------------------------------------

def fake_name(i):
  """The name of fake node `i`."""
  return f"kwok-{i:05d}"

def node_address(i, net=FAKE_NODE_NET):
  """Fake node `i`'s InternalIP: the `i`th host of `net`."""
  network = ipaddress.ip_network(net)
  if i + 1 >= network.num_addresses - 1:
    raise ValueError(f"{net} has no address for fake node {i}")
  return str(network.network_address + 1 + i)

def pod_cidr(i, subnet=POD_SUBNET, offset=FAKE_CIDR_OFFSET, prefix=24):
  """Fake node `i`'s podCIDR: a /`prefix` of the cluster's pod range,
  past the first `offset` (the real nodes')."""
  network = ipaddress.ip_network(subnet)
  k = offset + i
  if k >= 2 ** (prefix - network.prefixlen):
    raise ValueError(f"{subnet} has no /{prefix} for fake node {i}")
  base = int(network.network_address) + (k << (32 - prefix))
  return f"{ipaddress.IPv4Address(base)}/{prefix}"

def wg_public_key(i):
  """A WireGuard public key for fake node `i`: 32 bytes, base64, the
  same on every run. No handshake ever happens, so it needs no private
  key behind it."""
  return base64.b64encode(hashlib.sha256(f"kwok-{i}".encode())
                          .digest()).decode()

def fake_node(i, name=None):
  """Fake node `i` as the API takes it: its status is kept on create
  (a kubelet registers that way), so kwok keeps its addresses.

  Args:
    i: Index; the name, address, podCIDR and key derive from it.
    name: Override the name (a joining node).

  Returns:
    The Node, as a dict.
  """
  addr = node_address(i)
  cidr = pod_cidr(i)
  name = name or fake_name(i)
  return {
      "apiVersion": "v1", "kind": "Node",
      "metadata": {
          "name": name,
          "labels": {FAKE_LABEL: FAKE_VALUE,
                     "kubernetes.io/hostname": name,
                     "kubernetes.io/os": "linux",
                     "kubernetes.io/arch": "amd64"},
          "annotations": {
              "node.alpha.kubernetes.io/ttl": "0",
              "kwok.x-k8s.io/node": "fake",
              WG_KEY_ANNOTATION: wg_public_key(i),
              WG_ENDPOINT_ANNOTATION: f"{addr}:{WG_PORT}"},
      },
      "spec": {"podCIDR": cidr, "podCIDRs": [cidr],
               "taints": [{"key": FAKE_TAINT, "value": "fake",
                           "effect": "NoSchedule"}]},
      "status": {"addresses": [{"type": "InternalIP", "address": addr},
                               {"type": "Hostname", "address": name}]},
  }

def deployment_of(i, slot):
  """The label set (Deployment) of fake node `i`'s pod in `slot`."""
  return (i * PODS_PER_NODE + slot) // REPLICAS

def namespace_of(d):
  """The namespace of Deployment `d`."""
  return f"kw-{d // DEPLOYMENTS_PER_NS}"

def template_hash(d):
  """A stand-in for Deployment `d`'s pod-template-hash label."""
  return hashlib.sha256(f"d{d}".encode()).hexdigest()[:10]

def fake_pod(i, slot, gen=0):
  """The pod of fake node `i` in `slot`, generation `gen` (churn
  replaces a pod with the next generation, same labels).

  Returns:
    The Pod, as a dict, bound to the node (no scheduler).
  """
  d = deployment_of(i, slot)
  return {
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {
          "name": f"p{i:05d}-{slot:02d}-{gen}",
          "namespace": namespace_of(d),
          "labels": {"app": f"d{d}", "pod-template-hash": template_hash(d)},
      },
      "spec": {
          "nodeName": fake_name(i),
          "terminationGracePeriodSeconds": 0,
          "containers": [{"name": "app", "image": "fake",
                          "ports": [{"name": "http",
                                     "containerPort": APP_PORT}]}],
          "tolerations": [{"key": FAKE_TAINT, "operator": "Exists"},
                          {"key": "node.kubernetes.io/not-ready",
                           "operator": "Exists", "effect": "NoExecute"},
                          {"key": "node.kubernetes.io/unreachable",
                           "operator": "Exists", "effect": "NoExecute"}],
      },
  }

def service_of(d):
  """Deployment `d`'s Service."""
  return {
      "apiVersion": "v1", "kind": "Service",
      "metadata": {"name": f"d{d}", "namespace": namespace_of(d)},
      "spec": {"selector": {"app": f"d{d}"},
               "ports": [{"name": "http", "port": 80,
                          "targetPort": APP_PORT, "protocol": "TCP"}]},
  }

def policy_of(ns):
  """Namespace `ns`'s NetworkPolicy: its pods admit its own pods."""
  return {
      "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
      "metadata": {"name": "same-namespace", "namespace": ns},
      "spec": {"podSelector": {},
               "policyTypes": ["Ingress"],
               "ingress": [{"from": [{"podSelector": {}}],
                            "ports": [{"protocol": "TCP",
                                       "port": APP_PORT}]}]},
  }

def deployments_for(nodes):
  """The Deployments `nodes` fake nodes' pods make: range(n)."""
  return range(-(-nodes * PODS_PER_NODE // REPLICAS))

def namespaces_for(nodes):
  """The namespaces of `nodes` fake nodes' Deployments, in order."""
  out = []
  for d in deployments_for(nodes):
    ns = namespace_of(d)
    if not out or out[-1] != ns:
      out.append(ns)
  return out

def growth(prev, nodes):
  """What growing from `prev` to `nodes` fake nodes creates.

  Returns:
    {"namespaces", "nodes", "pods", "services", "policies"}: lists of
    objects (dicts), in the order to create them.
  """
  old_d = set(deployments_for(prev))
  old_ns = set(namespaces_for(prev))
  new_ns = [n for n in namespaces_for(nodes) if n not in old_ns]
  return {
      "namespaces": [{"apiVersion": "v1", "kind": "Namespace",
                      "metadata": {"name": n}} for n in new_ns],
      "nodes": [fake_node(i) for i in range(prev, nodes)],
      "pods": [fake_pod(i, s) for i in range(prev, nodes)
               for s in range(PODS_PER_NODE)],
      "services": [service_of(d) for d in deployments_for(nodes)
                   if d not in old_d],
      "policies": [policy_of(n) for n in new_ns],
  }

def expected(nodes):
  """The workload's counts at `nodes` fake nodes."""
  return {"fake_nodes": nodes, "pods": nodes * PODS_PER_NODE,
          "identities": len(deployments_for(nodes)),
          "services": len(deployments_for(nodes)),
          "namespaces": len(namespaces_for(nodes)),
          "policies": len(namespaces_for(nodes))}

def policy_entries(nodes):
  """`pol_in` entries the workload's policies make: per namespace,
  every (local, peer) pair of its identities, at one port."""
  total = 0
  per_ns = {}
  for d in deployments_for(nodes):
    per_ns[namespace_of(d)] = per_ns.get(namespace_of(d), 0) + 1
  for k in per_ns.values():
    total += k * k
  return total

# --- Pure parts: reading what was measured -----------------------------

def parse_proc_stat(text):
  """CPU ticks of one process and its waited-for children, from
  /proc/<pid>/stat."""
  # The command name is in parentheses and may hold spaces.
  rest = text[text.rindex(")") + 2:].split()
  # Fields 14-17 (utime, stime, cutime, cstime); rest[0] is field 3.
  return sum(int(x) for x in rest[11:15])

def parse_proc_status(text):
  """{VmRSS, VmHWM}: kB, from /proc/<pid>/status."""
  out = {}
  for line in text.splitlines():
    key, _, value = line.partition(":")
    if key in ("VmRSS", "VmHWM"):
      out[key] = int(value.split()[0])
  return out

def parse_labels(text):
  """{name: value} of a Prometheus label set's inside."""
  out = {}
  for m in re.finditer(r'(\w+)="((?:[^"\\]|\\.)*)"', text):
    out[m.group(1)] = m.group(2)
  return out

def parse_metrics(text):
  """[(name, {labels}, value)] of a Prometheus text exposition."""
  out = []
  for line in text.splitlines():
    if not line or line.startswith("#"):
      continue
    m = re.match(r"^([a-zA-Z_:][\w:]*)(\{(.*)\})?\s+(\S+)", line)
    if not m:
      continue
    try:
      value = float(m.group(4))
    except ValueError:
      continue
    out.append((m.group(1), parse_labels(m.group(3) or ""), value))
  return out

def metric_tables(samples):
  """{table: [entries, capacity]} from fd's f_table_entries and
  f_table_capacity."""
  out = {}
  for name, labels, value in samples:
    if name in ("f_table_entries", "f_table_capacity") and "table" in labels:
      row = out.setdefault(labels["table"], [None, None])
      row[0 if name == "f_table_entries" else 1] = int(value)
  return out

def metric_values(samples, names=AGENT_GAUGES):
  """{name or name{k=v,...}: value} of the agent's own metrics."""
  out = {}
  for name, labels, value in samples:
    if name not in names:
      continue
    key = name
    if labels:
      key += "{" + ",".join(f"{k}={v}" for k, v in sorted(labels.items())) \
          + "}"
    out[key] = value
  return out

def parse_sync_lines(text):
  """[(ms, entries, planned, compiled)] of the agent's `sync:` lines."""
  out = []
  for m in SYNC_LINE.finditer(text):
    out.append((int(m.group(6)), int(m.group(2)), int(m.group(4)),
                m.group(1) == "COMPILED"))
  return out

def parse_k8s_time(stamp):
  """Seconds since the epoch of an RFC 3339 time as the kubelet's log
  timestamps and the API write them (UTC, up to nanoseconds)."""
  stamp = stamp.rstrip("Z")
  whole, _, frac = stamp.partition(".")
  t = datetime.datetime.strptime(whole, "%Y-%m-%dT%H:%M:%S").replace(
      tzinfo=datetime.timezone.utc).timestamp()
  return t + (float("0." + frac) if frac else 0.0)

def first_line_time(text, needle):
  """The kubelet timestamp (epoch seconds) of the first line of a
  `timestamps=true` log holding `needle`, or None."""
  for line in text.splitlines():
    stamp, _, rest = line.partition(" ")
    if needle in rest:
      try:
        return parse_k8s_time(stamp)
      except ValueError:
        continue
  return None

def summarize(values):
  """{median, min, max, n} of the numbers in `values` (None skipped)."""
  vals = sorted(v for v in values if v is not None)
  if not vals:
    return {"median": None, "min": None, "max": None, "n": 0}
  return {"median": statistics.median(vals), "min": vals[0],
          "max": vals[-1], "n": len(vals)}

def api_estimate(lists, watch_rest, watch_churn, agents, identities=None):
  """What `agents` agents would cost the API server, from one's traffic.

  Args:
    lists: {kind: {"bytes", "items"}}: one full list of each collection.
    watch_rest: {kind: {"events", "bytes", "seconds"}} at rest.
    watch_churn: the same while pods churn.
    agents: How many agents (one per node).
    identities: {"bytes", "rest_per_s", "churn_per_s"}: the size of
      kube-system/f-identities, and how often one agent reads it whole
      at rest and while pods churn; None when not measured.

  Returns:
    {"list_mib_per_agent", "relist_all_gib", "watch_rest_mibps",
     "watch_churn_mibps", "events_rest_per_s", "events_churn_per_s"}:
    a full re-list by every agent at once, and the watch streams the
    API server writes to all of them, in MiB a second.
  """
  def rate(w, key):
    return sum(v[key] / v["seconds"] for v in w.values() if v["seconds"])
  list_bytes = sum(v["bytes"] for v in lists.values())
  ident = identities or {"bytes": 0, "rest_per_s": 0, "churn_per_s": 0}
  return {
      "identity_rest_mibps": (ident["bytes"] * ident["rest_per_s"]
                              * agents / 2**20),
      "identity_churn_mibps": (ident["bytes"] * ident["churn_per_s"]
                               * agents / 2**20),
      "agents": agents,
      "list_mib_per_agent": list_bytes / 2**20,
      "relist_all_gib": list_bytes * agents / 2**30,
      "watch_rest_mibps": rate(watch_rest, "bytes") * agents / 2**20,
      "watch_churn_mibps": rate(watch_churn, "bytes") * agents / 2**20,
      "events_rest_per_s": rate(watch_rest, "events") * agents,
      "events_churn_per_s": rate(watch_churn, "events") * agents,
  }

def identity_reads(step, refresh=None, watch=False):
  """How often one agent reads kube-system/f-identities whole: every
  pass (`refresh` None, f-agent before --identity-refresh), at most
  every `refresh` seconds, or never once it is watched (`watch`; what
  it is sent then is in the watch figures, as `identities`)."""
  def per_s(window):
    if watch:
      return 0.0
    passes = window["passes_per_s"]
    return passes if refresh is None else min(passes, 1.0 / refresh)
  return {"bytes": step["identity_cm_bytes"],
          "rest_per_s": per_s(step["rest"]),
          "churn_per_s": per_s(step["churn"])}

def configmap_gets(samples):
  """(requests, bytes) of the GETs of a single ConfigMap the API server
  has answered, from its /metrics: every client's, the agents' reads of
  kube-system/f-identities among them."""
  count = size = 0.0
  for name, labels, value in samples:
    if (labels.get("resource") != "configmaps" or labels.get("verb") != "GET"
        or labels.get("scope", "resource") != "resource"):
      continue
    if name == "apiserver_request_total":
      count += value
    elif name == "apiserver_response_sizes_sum":
      size += value
  return count, size

def watch_mibps(window, kind, agents):
  """MiB/s the API server writes to `agents` agents on one watch, from
  one window's count of it; None when it was not watched."""
  w = (window.get("watch") or {}).get(kind)
  if not w or not w["seconds"]:
    return None
  return w["bytes"] / w["seconds"] * agents / 2**20

# --- Pure parts: the report ---------------------------------------------

def _fmt(v, spec="{:.2f}"):
  return "-" if v is None else spec.format(v)

def _med(s, spec="{:.2f}"):
  """median (min-max) of a summarize() dict."""
  if not s or not s.get("n"):
    return "-"
  if s["n"] == 1:
    return spec.format(s["median"])
  return (f"{spec.format(s['median'])} ({spec.format(s['min'])}-"
          f"{spec.format(s['max'])})")

def report(doc):
  """Markdown tables of a results file."""
  steps = doc["steps"]
  out = []
  head = "| fake nodes | " + " | ".join(
      f"{s['nodes']:,}" for s in steps) + " |"
  rule = "|---|" + "---|" * len(steps)

  def row(label, fn):
    cells = []
    for s in steps:
      try:
        cells.append(fn(s))
      except (KeyError, TypeError, IndexError):
        cells.append("-")
    return f"| {label} | " + " | ".join(cells) + " |"

  out += ["**The cluster at each step**", "", head, rule]
  out.append(row("pods (fake)", lambda s: f"{s['counts']['pods']:,}"))
  out.append(row("identities (label sets)",
                 lambda s: f"{s['counts']['identities']:,}"))
  out.append(row("Services", lambda s: f"{s['counts']['services']:,}"))
  out.append(row("NetworkPolicies",
                 lambda s: f"{s['counts']['policies']:,}"))
  out.append(row("pol_in entries (planned)",
                 lambda s: f"{s['counts']['pol_in_entries']:,}"))
  out += ["", "**The worker's agent**", "", head, rule]
  out.append(row("RSS at rest, MiB",
                 lambda s: _fmt(s["rest"]["agent_rss_mib"], "{:.0f}")))
  out.append(row("peak RSS, MiB",
                 lambda s: _fmt(s["churn"]["agent_hwm_mib"], "{:.0f}")))
  out.append(row("CPU at rest, cores",
                 lambda s: _fmt(s["rest"]["agent_cores"])))
  out.append(row("CPU, pods churning, cores",
                 lambda s: _fmt(s["churn"]["agent_cores"])))
  out.append(row("passes a second at rest",
                 lambda s: _fmt(s["rest"]["passes_per_s"])))
  out.append(row("of which checks, translating nothing",
                 lambda s: _fmt(s["rest"]["checks_per_s"])))
  out.append(row("passes a second, churning",
                 lambda s: _fmt(s["churn"]["passes_per_s"])))
  out.append(row("of which incremental",
                 lambda s: _fmt(s["churn"]["incremental_per_s"])))
  out.append(row("the last pass, sampled at rest, ms",
                 lambda s: _med(s["rest"]["last_sync_ms"], "{:.0f}")))
  out.append(row("a pass that wrote, churning, ms",
                 lambda s: _med(s["churn"]["sync_ms"], "{:.0f}")))
  out.append(row("fd working set, MiB",
                 lambda s: _fmt(s["rest"]["fd_ws_mib"], "{:.0f}")))
  out += ["", "**Time to be in force on the worker, seconds**, median "
          "(min-max)", "", head, rule]
  out.append(row("a new Service, created to first connection",
                 lambda s: _med(s["probes"]["service_create"])))
  out.append(row("its selector changed, to the new backend",
                 lambda s: _med(s["probes"]["service_change"])))
  out.append(row("a NetworkPolicy, created to refusing",
                 lambda s: _med(s["probes"]["policy_apply"])))
  out.append(row("the NetworkPolicy deleted, to answering",
                 lambda s: _med(s["probes"]["policy_remove"])))
  out.append(row("a node joins, to its WireGuard route",
                 lambda s: _med(s["probes"]["join"])))
  out.append(row("a new Service, pods churning",
                 lambda s: _med(s["probes"]["churn_service_create"])))
  out += ["", "**The worker's tables, entries / size**", "", head, rule]
  names = []
  for s in steps:
    for n in (s.get("tables") or {}):
      if n not in names:
        names.append(n)
  for n in sorted(names):
    out.append(row(n, lambda s, n=n: "{:,} / {:,}".format(*s["tables"][n])
                   if s["tables"][n][0] is not None else "-"))
  out.append(row("WireGuard peers", lambda s: "{:,}".format(
      int(s["metrics"]["f_agent_wireguard_peers"]))))
  out.append(row("policy stale", lambda s: str(
      int(s["metrics"]["f_agent_policy_stale"]))))
  out.append(row("incremental checks, equal / differs", lambda s: "{} / {}"
                 .format(*(int(s["metrics"][
                     "f_agent_incremental_checks_total{result=%s}" % r])
                           for r in ("equal", "differs")))))
  out += ["", "**API server, estimated for one agent per node** (from one "
          "agent's lists and watches)", "", head, rule]
  out.append(row("one agent's full list, MiB",
                 lambda s: _fmt(s["api"]["list_mib_per_agent"], "{:.1f}")))
  out.append(row("every agent re-listing at once, GiB",
                 lambda s: _fmt(s["api"]["relist_all_gib"], "{:.1f}")))
  out.append(row("watch events written a second, at rest",
                 lambda s: _fmt(s["api"]["events_rest_per_s"], "{:,.0f}")))
  out.append(row("watch MiB/s written, at rest",
                 lambda s: _fmt(s["api"]["watch_rest_mibps"], "{:.1f}")))
  out.append(row("watch MiB/s written, pods churning",
                 lambda s: _fmt(s["api"]["watch_churn_mibps"], "{:.1f}")))
  out.append(row("kube-system/f-identities, KiB",
                 lambda s: _fmt(s["identity_cm_bytes"] / 1024, "{:.0f}")))
  out.append(row("its reads, MiB/s, at rest",
                 lambda s: _fmt(s["api"]["identity_rest_mibps"], "{:.1f}")))
  out.append(row("its reads, MiB/s, pods churning",
                 lambda s: _fmt(s["api"]["identity_churn_mibps"], "{:.1f}")))
  out.append(row("its watch, MiB/s, at rest", lambda s: _fmt(watch_mibps(
      s["rest"], "identities", s["api"]["agents"]), "{:.2f}")))
  out.append(row("its watch, MiB/s, pods churning", lambda s: _fmt(
      watch_mibps(s["churn"], "identities", s["api"]["agents"]), "{:.2f}")))
  out += ["", "**API server, measured** (its /metrics: every client, two "
          "agents among them)", "", head, rule]
  out.append(row("ConfigMap GETs a second, at rest",
                 lambda s: _fmt(s["rest"]["cm_gets_per_s"])))
  out.append(row("ConfigMap GETs a second, pods churning",
                 lambda s: _fmt(s["churn"]["cm_gets_per_s"])))
  out.append(row("ConfigMap GET KiB/s, pods churning",
                 lambda s: _fmt(s["churn"]["cm_get_bytes_per_s"] / 1024,
                                "{:.1f}")))
  return "\n".join(out)

# --- The API ------------------------------------------------------------

class Api:
  """The API server, as the kubeconfig's admin, over TLS."""

  def __init__(self, kubeconfig, kubectl, work):
    doc = json.loads(subprocess.run(
        [kubectl, "--kubeconfig", str(kubeconfig), "config", "view",
         "--raw", "--minify", "-o", "json"], check=True,
        capture_output=True, text=True).stdout)
    cluster = doc["clusters"][0]["cluster"]
    user = doc["users"][0]["user"]
    url = urllib.parse.urlparse(cluster["server"])
    self.host, self.port = url.hostname, url.port or 443
    work = pathlib.Path(work)
    paths = {}
    for key in ("certificate-authority-data", "client-certificate-data",
                "client-key-data"):
      p = work / f"api-{key}.pem"
      p.write_bytes(base64.b64decode(cluster.get(key) or user.get(key)))
      p.chmod(0o600)
      paths[key] = p
    self.ctx = ssl.create_default_context(
        cafile=str(paths["certificate-authority-data"]))
    self.ctx.load_cert_chain(str(paths["client-certificate-data"]),
                             str(paths["client-key-data"]))
    self.local = threading.local()

  def conn(self, timeout=60):
    """A new connection."""
    return http.client.HTTPSConnection(self.host, self.port,
                                       context=self.ctx, timeout=timeout)

  def call(self, method, path, body=None, ctype="application/json",
           raw=False, ok=()):
    """One request on this thread's connection; the decoded answer.

    `ok` are statuses that are not errors (409: it exists). 429 and 5xx
    are retried."""
    data = None if body is None else json.dumps(body).encode()
    for attempt in range(10):
      c = getattr(self.local, "c", None)
      if c is None:
        c = self.local.c = self.conn()
      try:
        c.request(method, path, body=data,
                  headers={"Content-Type": ctype,
                           "Accept": "application/json"})
        r = c.getresponse()
        payload = r.read()
      except (OSError, http.client.HTTPException):
        self.local.c = None
        time.sleep(0.2 * (attempt + 1))
        continue
      if r.status in (429, 500, 502, 503, 504):
        time.sleep(0.2 * (attempt + 1))
        continue
      if r.status // 100 != 2 and r.status not in ok:
        raise RuntimeError(f"{method} {path}: HTTP {r.status}: "
                           f"{payload[:300]!r}")
      if raw:
        return payload
      return json.loads(payload) if payload else {}
    raise RuntimeError(f"{method} {path}: gave up")

  def create_all(self, objs, threads=32):
    """POST every object (409 is fine); seconds taken."""
    t0 = time.monotonic()

    def create(obj):
      self.call("POST", collection_path(obj), obj, ok=(409,))
    with concurrent.futures.ThreadPoolExecutor(threads) as pool:
      for f in [pool.submit(create, o) for o in objs]:
        f.result()
    return time.monotonic() - t0

  def list_bytes(self, path, page=500):
    """{"items", "bytes", "seconds"} of one paged list, as an agent's
    informer makes it (kube.Informer.list_all)."""
    t0 = time.monotonic()
    items = size = 0
    token = None
    while True:
      q = {"limit": page}
      if token:
        q["continue"] = token
      raw = self.call("GET", with_query(path, q), raw=True)
      size += len(raw)
      doc = json.loads(raw)
      items += len(doc.get("items") or [])
      token = (doc.get("metadata") or {}).get("continue")
      if not token:
        return {"items": items, "bytes": size,
                "seconds": time.monotonic() - t0}

def with_query(path, query):
  """`path` with `query` ({name: value}) added to any it has."""
  return path + ("&" if "?" in path else "?") + urllib.parse.urlencode(query)

def collection_path(obj):
  """The collection an object is created in."""
  kind = obj["kind"]
  ns = obj["metadata"].get("namespace")
  group = {"NetworkPolicy": "/apis/networking.k8s.io/v1",
           "Role": "/apis/rbac.authorization.k8s.io/v1",
           "RoleBinding": "/apis/rbac.authorization.k8s.io/v1"}.get(
               kind, "/api/v1")
  plural = {"NetworkPolicy": "networkpolicies", "Policy": "policies"}.get(
      kind, kind.lower() + "s")
  return f"{group}/namespaces/{ns}/{plural}" if ns else f"{group}/{plural}"

class WatchCounter(threading.Thread):
  """Watches one collection as an agent does and counts what arrives."""

  def __init__(self, api, kind, path):
    super().__init__(name=f"watch-{kind}", daemon=True)
    self.api = api
    self.kind = kind
    self.path = path
    self.events = 0
    self.bytes = 0
    self.stop = threading.Event()

  def snapshot(self):
    """(events, bytes) so far."""
    return self.events, self.bytes

  def run(self):
    while not self.stop.is_set():
      try:
        rv = self.api.call("GET", with_query(self.path, {"limit": 1}))[
            "metadata"]["resourceVersion"]
        q = {"watch": "1", "resourceVersion": rv,
             "allowWatchBookmarks": "true", "timeoutSeconds": "300"}
        c = self.api.conn(timeout=330)
        c.request("GET", with_query(self.path, q),
                  headers={"Accept": "application/json"})
        r = c.getresponse()
        while not self.stop.is_set():
          line = r.readline()
          if not line:
            break
          self.bytes += len(line)
          self.events += 1
        c.close()
      except Exception:  # noqa: BLE001 - a counter keeps counting
        time.sleep(1)

# --- The cluster ----------------------------------------------------------

def log(msg):
  """A timestamped progress line."""
  print(f"[{time.strftime('%H:%M:%S')}] {msg}", flush=True)

class Env:
  """The tools and the work directory."""

  def __init__(self, args):
    self.kind = args.kind
    self.kubectl = args.kubectl
    self.kwok = args.kwok
    self.work = pathlib.Path(args.work).resolve()
    self.work.mkdir(parents=True, exist_ok=True)
    self.kubeconfig = self.work / "kubeconfig"
    self.image = args.image
    self.compiler_image = args.compiler_image

  def sh(self, *argv, check=True, stdin=None, quiet=False):
    """Run a command; its stdout."""
    if not quiet:
      log("+ " + " ".join(str(a) for a in argv))
    r = subprocess.run([str(a) for a in argv], input=stdin, text=True,
                       capture_output=True, check=False)
    if check and r.returncode:
      raise RuntimeError(f"{argv[0]} exit {r.returncode}: "
                         f"{r.stderr[-2000:]}")
    return r.stdout

  def k(self, *argv, **kw):
    """kubectl on the cluster."""
    return self.sh(self.kubectl, "--kubeconfig", self.kubeconfig, *argv,
                   **kw)

  def node(self, role):
    """The docker container of the kind node with `role`."""
    return f"{CLUSTER}-{role}"

def manifest(image, compiler_image, api_host="172.18.0.2"):
  """deploy/k8s/f-cni.yaml for this cluster: the built images, WireGuard
  on, and the API server's address for a node's first moments (there is
  no kube-proxy: f translates every ClusterIP, so a Service probe
  measures f and nothing else)."""
  text = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  text = re.sub(r"ghcr\.io/einheitdev/f:\S+", image, text)
  text = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+", compiler_image, text)
  head = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  if head not in text:
    raise RuntimeError("f-cni.yaml: the ConfigMap's data moved")
  text = text.replace(head, head + (
      f'  encryption: wireguard\n  api-host: "{api_host}"\n'
      '  api-port: "6443"\n'), 1)
  return text

AVOID_FAKE = {"spec": {"template": {"spec": {"affinity": {"nodeAffinity": {
    "requiredDuringSchedulingIgnoredDuringExecution": {
        "nodeSelectorTerms": [{"matchExpressions": [
            {"key": FAKE_LABEL, "operator": "NotIn",
             "values": [FAKE_VALUE]}]}]}}}}}}}

def probe_objects(probe_source, compiler_image, worker):
  """The probe namespace: a client pod (python, from the compiler
  image) with svc_probe.py, and backends probe-a and probe-b, all on
  the worker."""
  ns = PROBE_NS
  agn = lambda name: {  # noqa: E731
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": name, "namespace": ns,
                   "labels": {"probe": name.split("-")[1]}},
      "spec": {"nodeName": worker, "terminationGracePeriodSeconds": 1,
               "containers": [{
                   "name": "main", "image": AGNHOST,
                   "args": ["serve-hostname", "--tcp", "--http=false",
                            "--port", str(PROBE_PORT)]}]}}
  return [
      {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}},
      {"apiVersion": "v1", "kind": "ServiceAccount",
       "metadata": {"name": "probe", "namespace": ns}},
      {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "Role",
       "metadata": {"name": "probe", "namespace": ns},
       "rules": [{"apiGroups": [""], "resources": ["services"],
                  "verbs": ["*"]},
                 {"apiGroups": ["networking.k8s.io"],
                  "resources": ["networkpolicies"], "verbs": ["*"]}]},
      {"apiVersion": "rbac.authorization.k8s.io/v1", "kind": "RoleBinding",
       "metadata": {"name": "probe", "namespace": ns},
       "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role",
                   "name": "probe"},
       "subjects": [{"kind": "ServiceAccount", "name": "probe",
                     "namespace": ns}]},
      {"apiVersion": "v1", "kind": "ConfigMap",
       "metadata": {"name": "svc-probe", "namespace": ns},
       "data": {"svc_probe.py": probe_source}},
      {"apiVersion": "v1", "kind": "Pod",
       "metadata": {"name": "client", "namespace": ns,
                    "labels": {"role": "client"}},
       "spec": {"nodeName": worker, "serviceAccountName": "probe",
                "terminationGracePeriodSeconds": 1,
                "containers": [{
                    "name": "main", "image": compiler_image,
                    "command": ["python3", "-c",
                                "import time; time.sleep(10**9)"],
                    "volumeMounts": [{"name": "probe",
                                      "mountPath": "/probe"}]}],
                "volumes": [{"name": "probe",
                             "configMap": {"name": "svc-probe"}}]}},
      agn("probe-a"), agn("probe-b"),
  ]

def load_image(image, node):
  """`docker save` into a kind node's containerd, this platform only
  (`kind load` imports every platform, and a multi-platform image
  pulled for one has not got the others)."""
  log(f"+ load {image} into {node}")
  save = subprocess.Popen(["docker", "save", image], stdout=subprocess.PIPE)
  imp = subprocess.run(["docker", "exec", "-i", node, "ctr", "--namespace",
                        "k8s.io", "images", "import", "--digests",
                        "--snapshotter=overlayfs", "-"], stdin=save.stdout,
                       capture_output=True, text=True, check=False)
  save.stdout.close()
  if save.wait() or imp.returncode:
    raise RuntimeError(f"load {image} into {node}: {imp.stderr[-1000:]}")

def up(env):
  """The cluster, f on it, the probes and kwok."""
  cfg = env.work / "kind.yaml"
  cfg.write_text(KIND_CONFIG.format(pod_subnet=POD_SUBNET,
                                    service_subnet=SERVICE_SUBNET))
  if CLUSTER not in env.sh(env.kind, "get", "clusters").split():
    env.sh(env.kind, "create", "cluster", "--name", CLUSTER, "--config",
           cfg, "--kubeconfig", env.kubeconfig, "--wait", "0s")
  for role in ("control-plane", "worker"):
    for image in (env.image, env.compiler_image, AGNHOST):
      load_image(image, env.node(role))
  for role in ("control-plane", "worker"):
    # Nothing an agent or WireGuard sends to a fake node leaves the node.
    env.sh("docker", "exec", env.node(role), "ip", "route", "replace",
           "blackhole", FAKE_NODE_NET)
  api = env.sh("docker", "inspect", "-f",
               "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}",
               env.node("control-plane")).strip()
  env.k("apply", "-f", "-", stdin=manifest(
      "docker.io/library/" + env.image,
      "docker.io/library/" + env.compiler_image, api))
  env.k("-n", "kube-system", "patch", "daemonset", "f", "--type",
        "strategic", "-p", json.dumps(AVOID_FAKE))
  env.k("-n", "kube-system", "rollout", "status", "ds/f", "--timeout",
        "600s")
  worker = env.node("worker")
  objs = probe_objects((HERE / "svc_probe.py").read_text(),
                       "docker.io/library/" + env.compiler_image, worker)
  env.k("apply", "-f", "-", stdin=json.dumps(
      {"apiVersion": "v1", "kind": "List", "items": objs}))
  env.k("-n", PROBE_NS, "wait", "--for=condition=Ready", "pod", "--all",
        "--timeout", "300s")
  start_kwok(env)

def start_kwok(env):
  """kwok on this machine, managing the nodes labelled type=kwok."""
  pidfile = env.work / "kwok.pid"
  if pidfile.exists():
    try:
      os.kill(int(pidfile.read_text()), 0)
      log("kwok: running")
      return
    except (OSError, ValueError):
      pass
  cfg = env.work / "kwok.yaml"
  stages = (env.work / "stage-fast.yaml")
  cfg.write_text(KWOK_CONFIG.format(label=FAKE_LABEL, value=FAKE_VALUE)
                 + "---\n" + stages.read_text())
  logf = open(env.work / "kwok.log", "ab")  # noqa: SIM115 - kwok's
  p = subprocess.Popen([env.kwok, "--kubeconfig", env.kubeconfig,
                        "--config", cfg, "--manage-all-nodes=false"],
                       stdout=logf, stderr=subprocess.STDOUT,
                       start_new_session=True)
  pidfile.write_text(str(p.pid))
  log(f"kwok: pid {p.pid}")

def stop_kwok(env):
  """Stop the kwok `up` started."""
  pidfile = env.work / "kwok.pid"
  if not pidfile.exists():
    return
  try:
    os.kill(int(pidfile.read_text()), signal.SIGTERM)
  except (OSError, ValueError):
    pass
  pidfile.unlink()

def down(env):
  """kwok stopped, the cluster deleted."""
  stop_kwok(env)
  env.sh(env.kind, "delete", "cluster", "--name", CLUSTER, check=False)

# --- Measuring the worker -----------------------------------------------

class Host:
  """The worker's agent and fd, read from this machine's /proc and the
  kubelet's summary."""

  def __init__(self, env, api):
    self.env = env
    self.api = api
    self.worker = env.node("worker")
    self.cid = env.sh("docker", "inspect", "-f", "{{.Id}}", self.worker,
                      quiet=True).strip()
    self.cp_cid = env.sh("docker", "inspect", "-f", "{{.Id}}",
                         env.node("control-plane"), quiet=True).strip()
    self.ip = env.sh("docker", "inspect", "-f",
                     "{{range .NetworkSettings.Networks}}{{.IPAddress}}"
                     "{{end}}", self.worker, quiet=True).strip()
    self.tick = os.sysconf("SC_CLK_TCK")

  def _pids(self, cid, needle):
    out = []
    for d in os.listdir("/proc"):
      if not d.isdigit():
        continue
      try:
        with open(f"/proc/{d}/cmdline", "rb") as f:
          cmd = f.read().replace(b"\0", b" ").decode(errors="replace")
        if needle not in cmd:
          continue
        with open(f"/proc/{d}/cgroup", encoding="utf-8") as f:
          if cid not in f.read():
            continue
      except OSError:
        continue
      out.append(int(d))
    return sorted(out)

  def agent_pid(self):
    """The worker's f-agent process (the oldest that runs the loop)."""
    pids = [p for p in self._pids(self.cid, "f-agent")
            if "--pre-stop" not in open(f"/proc/{p}/cmdline").read()]
    return pids[0] if pids else None

  def proc(self, pid):
    """{"ticks", "rss_kb", "hwm_kb"} of one process."""
    with open(f"/proc/{pid}/stat", encoding="utf-8") as f:
      ticks = parse_proc_stat(f.read())
    with open(f"/proc/{pid}/status", encoding="utf-8") as f:
      st = parse_proc_status(f.read())
    return {"ticks": ticks, "rss_kb": st.get("VmRSS"),
            "hwm_kb": st.get("VmHWM")}

  def control_plane_rss(self):
    """{"kube-apiserver", "etcd", ...: MiB} of the control plane."""
    out = {}
    for name in ("kube-apiserver", "etcd", "kube-controller-manager"):
      pids = self._pids(self.cp_cid, name + " ")
      total = 0
      for p in pids:
        try:
          with open(f"/proc/{p}/status", encoding="utf-8") as f:
            total += parse_proc_status(f.read()).get("VmRSS", 0)
        except OSError:
          pass
      out[name] = total / 1024
    return out

  def summary(self):
    """{container: (working set bytes, cpu ns)} of the worker's f pod."""
    doc = self.api.call(
        "GET", f"/api/v1/nodes/{self.worker}/proxy/stats/summary")
    out = {}
    for pod in doc.get("pods", []):
      ref = pod.get("podRef", {})
      if ref.get("namespace") == "kube-system" and re.match(
          r"^f-[a-z0-9]{5}$", ref.get("name", "")):
        for c in pod.get("containers", []):
          out[c["name"]] = ((c.get("memory") or {}).get("workingSetBytes"),
                            (c.get("cpu") or {}).get("usageCoreNanoSeconds"))
    return out

  def metrics(self):
    """The worker agent's /metrics, parsed."""
    with urllib.request.urlopen(f"http://{self.ip}:{METRICS_PORT}/metrics",
                                timeout=30) as r:
      return parse_metrics(r.read().decode())

  def f_pod(self):
    """The name of the worker's f pod and its agent's restarts."""
    doc = self.api.call(
        "GET", "/api/v1/namespaces/kube-system/pods?labelSelector="
        "app.kubernetes.io/name%3Df&fieldSelector=spec.nodeName%3D"
        + self.worker)
    pod = doc["items"][0]
    restarts = sum(c.get("restartCount", 0)
                   for c in pod["status"].get("containerStatuses", []))
    return pod["metadata"]["name"], restarts

  def logs(self, since):
    """The worker agent's log lines since epoch `since`, timestamped."""
    name, _ = self.f_pod()
    stamp = datetime.datetime.fromtimestamp(
        since, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return self.api.call(
        "GET", f"/api/v1/namespaces/kube-system/pods/{name}/log?"
        + urllib.parse.urlencode({"container": "agent", "timestamps": "true",
                                  "sinceTime": stamp}), raw=True).decode(
                                      errors="replace")

class Bench:
  """The ladder: grow, settle, measure."""

  def __init__(self, env, args):
    self.env = env
    self.args = args
    self.api = Api(env.kubeconfig, env.kubectl, env.work)
    self.host = Host(env, self.api)
    self.watchers = [WatchCounter(self.api, k, p) for k, p in WATCHED]
    for w in self.watchers:
      w.start()
    self.gens = {}
    self.doc = {"date": time.strftime("%Y-%m-%d"),
                "config": {"pods_per_node": PODS_PER_NODE,
                           "replicas": REPLICAS,
                           "deployments_per_namespace": DEPLOYMENTS_PER_NS,
                           "encryption": "wireguard",
                           "churn_rate": args.churn_rate,
                           "window_s": args.window},
                "steps": [], "errors": []}

  def api_metrics(self):
    """The API server's /metrics, parsed."""
    return parse_metrics(self.api.call("GET", "/metrics", raw=True).decode(
        errors="replace"))

  def save(self):
    """Write the results so far."""
    pathlib.Path(self.args.out).write_text(json.dumps(self.doc, indent=1))

  def window(self, seconds, during=None):
    """CPU, memory, passes and watch traffic over `seconds`; `during`
    runs alongside (churn) and its result is returned too."""
    pid = self.host.agent_pid()
    t0 = time.time()
    a0 = configmap_gets(self.api_metrics())
    m0 = metric_values(self.host.metrics())
    p0 = self.host.proc(pid)
    s0 = self.host.summary()
    w0 = {w.kind: w.snapshot() for w in self.watchers}
    side = None
    last = []
    stop = threading.Event()

    def sample():
      # The last pass's duration, every few seconds: a pass that writes
      # nothing logs no `sync:` line.
      while not stop.wait(5):
        try:
          m = metric_values(self.host.metrics())
          last.append(m.get("f_agent_last_sync_seconds"))
        except OSError:
          pass
    sampler = threading.Thread(target=sample, daemon=True)
    sampler.start()
    if during is not None:
      side = during(seconds)
    else:
      time.sleep(seconds)
    stop.set()
    sampler.join()
    w1 = {w.kind: w.snapshot() for w in self.watchers}
    p1 = self.host.proc(pid)
    s1 = self.host.summary()
    m1 = metric_values(self.host.metrics())
    a1 = configmap_gets(self.api_metrics())
    dt = time.time() - t0
    checks = (m1.get("f_agent_checks_total", 0)
              - m0.get("f_agent_checks_total", 0))
    incremental = (m1.get("f_agent_incremental_passes_total", 0)
                   - m0.get("f_agent_incremental_passes_total", 0))
    syncs = sum(v for k, v in m1.items() if k.startswith("f_agent_syncs"))
    syncs -= sum(v for k, v in m0.items() if k.startswith("f_agent_syncs"))
    failed = sum(v for k, v in m1.items() if k.startswith("f_agent_syncs")
                 and "result=failed" in k)
    failed -= sum(v for k, v in m0.items() if k.startswith("f_agent_syncs")
                  and "result=failed" in k)
    lines = parse_sync_lines(self.host.logs(t0))
    ws = {c: (v[0] or 0) / 2**20 for c, v in s1.items()}
    cpu_ct = {c: ((s1[c][1] or 0) - (s0.get(c, (0, 0))[1] or 0)) / 1e9 / dt
              for c in s1}
    return {
        "seconds": dt,
        "agent_cores": (p1["ticks"] - p0["ticks"]) / self.host.tick / dt,
        "agent_rss_mib": p1["rss_kb"] / 1024,
        "agent_hwm_mib": p1["hwm_kb"] / 1024,
        "agent_ws_mib": ws.get("agent"), "fd_ws_mib": ws.get("fd"),
        "agent_container_cores": cpu_ct.get("agent"),
        "fd_container_cores": cpu_ct.get("fd"),
        "passes_per_s": syncs / dt,
        "checks_per_s": checks / dt,
        "incremental_per_s": incremental / dt,
        "failed_per_s": failed / dt,
        "cm_gets_per_s": (a1[0] - a0[0]) / dt,
        "cm_get_bytes_per_s": (a1[1] - a0[1]) / dt,
        "sync_ms": summarize([ms for ms, *_ in lines]),
        "sync_lines": len(lines),
        "last_sync_ms": summarize(None if v is None else v * 1000
                                  for v in last),
        "watch": {k: {"events": w1[k][0] - w0[k][0],
                      "bytes": w1[k][1] - w0[k][1], "seconds": dt}
                  for k in w0},
        "side": side,
    }

  def churn(self, nodes, rate):
    """A function churning pods across the fake nodes at `rate` a
    second for its argument's seconds: each a pod deleted and its next
    generation created, same labels."""
    def run(seconds):
      rng = random.Random(len(self.doc["steps"]))
      done = errors = 0
      t0 = time.monotonic()
      with concurrent.futures.ThreadPoolExecutor(16) as pool:
        futures = []
        while time.monotonic() - t0 < seconds:
          i, s = rng.randrange(nodes), rng.randrange(PODS_PER_NODE)
          if (i, s) in self.gens and self.gens[(i, s)] < 0:
            continue
          futures.append(pool.submit(self._replace, i, s))
          done += 1
          time.sleep(max(0.0, t0 + done / rate - time.monotonic()))
        for f in futures:
          if not f.result():
            errors += 1
      return {"replaced": done, "errors": errors,
              "rate": done / (time.monotonic() - t0)}
    return run

  def _replace(self, i, s):
    gen = self.gens.get((i, s), 0)
    self.gens[(i, s)] = -1
    old = fake_pod(i, s, gen)
    new = fake_pod(i, s, gen + 1)
    try:
      self.api.call(
          "DELETE", f"/api/v1/namespaces/{old['metadata']['namespace']}"
          f"/pods/{old['metadata']['name']}?gracePeriodSeconds=0",
          ok=(404,))
      self.api.call("POST", collection_path(new), new, ok=(409,))
      self.gens[(i, s)] = gen + 1
      return True
    except RuntimeError:
      self.gens[(i, s)] = gen
      return False

  def exec_probe(self, *argv, timeout=900):
    """svc_probe.py in the client pod; its JSON."""
    out = self.env.k("-n", PROBE_NS, "exec", "client", "--", "python3",
                     "/probe/svc_probe.py", *argv, "--namespace", PROBE_NS,
                     quiet=True)
    return json.loads(out.strip().splitlines()[-1])

  def probe_ip(self, name):
    """A probe pod's address."""
    return self.api.call(
        "GET", f"/api/v1/namespaces/{PROBE_NS}/pods/{name}")["status"][
            "podIP"]

  def join(self, k, reps, timeout=180):
    """Time for a joining node to be the worker's WireGuard peer and
    route, `reps` times; and for its leaving to remove them."""
    out = {"join": [], "leave": []}
    for r in range(reps):
      i = 30000 + k * 10 + r
      node = fake_node(i, name=f"kwok-join-{k}-{r}")
      addr = node_address(i)
      t0 = time.time()
      self.api.call("POST", "/api/v1/nodes", node, ok=(409,))
      t1 = self._wait_log(t0, f"wireguard: +{addr}/32 table", timeout)
      out["join"].append(None if t1 is None else t1 - t0)
      t2 = time.time()
      self.api.call("DELETE", f"/api/v1/nodes/{node['metadata']['name']}",
                    ok=(404,))
      t3 = self._wait_log(t2, f"wireguard: -{addr}/32 table", timeout)
      out["leave"].append(None if t3 is None else t3 - t2)
    return out

  def _wait_log(self, since, needle, timeout=180):
    deadline = time.time() + timeout
    while time.time() < deadline:
      t = first_line_time(self.host.logs(since - 2), needle)
      if t is not None:
        return t
      time.sleep(0.5)
    return None

  def settle(self, want_pods, timeout):
    """Wait until the worker's ipcache holds the cluster's pods and the
    agent's passes have caught up; seconds waited."""
    t0 = time.monotonic()
    last = None
    stable = 0
    while time.monotonic() - t0 < timeout:
      try:
        samples = self.host.metrics()
      except OSError:
        time.sleep(5)
        continue
      tables = metric_tables(samples)
      stale = metric_values(samples).get("f_agent_policy_stale")
      n = (tables.get("ipcache") or [0])[0] or 0
      # Caught up, or stuck where it says it cannot keep up.
      if n == last and (n >= want_pods or stale):
        stable += 1
        if stable >= 4:
          return time.monotonic() - t0
      else:
        stable = 0
      last = n
      time.sleep(5)
    return None

  def step(self, prev, nodes):
    """Grow to `nodes` fake nodes and measure."""
    log(f"step: {prev} -> {nodes} fake nodes")
    g = growth(prev, nodes)
    res = {"nodes": nodes, "counts": dict(expected(nodes)), "errors": []}
    res["counts"]["pol_in_entries"] = policy_entries(nodes)
    t0 = time.monotonic()
    for kind in ("namespaces", "nodes", "pods", "services", "policies"):
      took = self.api.create_all(g[kind], threads=self.args.threads)
      log(f"  created {len(g[kind])} {kind} in {took:.1f} s")
    res["create_s"] = time.monotonic() - t0
    # The ipcache: every pod, every node's address, the real ones'.
    want = (expected(nodes)["pods"] + nodes) * 0.98
    res["settle_s"] = self.settle(want, self.args.settle_timeout)
    log(f"  settled in {res['settle_s']}")
    res["lists"] = {k: self.api.list_bytes(p) for k, p in WATCHED}
    log("  rest window")
    res["rest"] = self.window(self.args.window)
    res["control_plane_mib"] = self.host.control_plane_rss()
    # An agent whose passes fail takes no change at all: one short try
    # of each probe says so, rather than every repetition timing out.
    res["broken"] = res["rest"]["failed_per_s"] > 0
    reps = "1" if res["broken"] else str(self.args.reps)
    wait = "30" if res["broken"] else "120"
    probes = {}
    log("  probes")
    try:
      r = self.exec_probe("probe", "--reps", reps, "--tag", f"s{nodes}",
                          "--timeout", wait)
      probes["service_create"] = summarize(
          x.get("create_to_connect_s") for x in r["reps"])
      probes["service_change"] = summarize(
          x.get("backend_change_s") for x in r["reps"])
      probes["service_raw"] = r
    except Exception as exc:  # noqa: BLE001 - recorded, the step goes on
      res["errors"].append(f"service probe: {exc}")
    try:
      r = self.exec_probe("policy", "--reps", reps, "--tag", f"s{nodes}",
                          "--backend", self.probe_ip("probe-a"),
                          "--port", str(PROBE_PORT), "--timeout", wait)
      probes["policy_apply"] = summarize(x["apply_s"] for x in r["reps"])
      probes["policy_remove"] = summarize(x["remove_s"] for x in r["reps"])
      probes["policy_raw"] = r
    except Exception as exc:  # noqa: BLE001
      res["errors"].append(f"policy probe: {exc}")
    try:
      j = self.join(len(self.doc["steps"]), int(reps), float(wait))
      probes["join"] = summarize(j["join"])
      probes["leave"] = summarize(j["leave"])
      probes["join_raw"] = j
    except Exception as exc:  # noqa: BLE001
      res["errors"].append(f"join probe: {exc}")
    log("  churn window")
    churn = self.churn(nodes, self.args.churn_rate)
    side = {}

    def during(seconds):
      t = threading.Thread(target=lambda: side.update(churn=churn(seconds)))
      t.start()
      time.sleep(min(10, seconds / 4))
      try:
        r = self.exec_probe("probe", "--reps", "3", "--tag", f"c{nodes}",
                            "--timeout", "120")
        side["probe"] = r
      except Exception as exc:  # noqa: BLE001
        side["probe_error"] = str(exc)
      t.join()
      return side
    res["churn"] = self.window(self.args.window, during=during)
    probes["churn_service_create"] = summarize(
        x.get("create_to_connect_s")
        for x in (side.get("probe") or {}).get("reps", []))
    res["probes"] = probes
    samples = self.host.metrics()
    res["tables"] = metric_tables(samples)
    res["metrics"] = metric_values(samples)
    res["f_pod"], res["agent_restarts"] = self.host.f_pod()
    res["identity_cm_bytes"] = len(self.api.call(
        "GET", "/api/v1/namespaces/kube-system/configmaps/f-identities",
        raw=True))
    res["api"] = api_estimate(
        res["lists"], res["rest"]["watch"], res["churn"]["watch"],
        nodes + 2, identity_reads(res, self.args.identity_refresh,
                                  self.args.identity_watch))
    log(f"  done: {json.dumps({k: res[k] for k in ('tables', 'errors')})}")
    return res

  def run(self, steps):
    """Every step, saving after each."""
    prev = self.args.start_from
    for n in steps:
      if n <= prev:
        continue
      try:
        self.doc["steps"].append(self.step(prev, n))
      except Exception as exc:  # noqa: BLE001 - say where it stopped
        self.doc["errors"].append(f"step {n}: {exc!r}")
        self.save()
        raise
      self.save()
      prev = n

# --- Entry point ----------------------------------------------------------

def main(argv=None):
  """Parse arguments, run a subcommand."""
  p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  p.add_argument("cmd", choices=["up", "run", "down", "report"])
  p.add_argument("file", nargs="?", help="report: the results file")
  p.add_argument("--kind", default="kind")
  p.add_argument("--kubectl", default="kubectl")
  p.add_argument("--kwok", default="kwok")
  p.add_argument("--work", default="kwok-scale-work")
  p.add_argument("--image", default="f-kwok:scale")
  p.add_argument("--compiler-image", default="f-kwok-compiler:scale")
  p.add_argument("--steps", default="100,500,1000,2000,5000")
  p.add_argument("--start-from", type=int, default=0,
                 help="fake nodes already in the cluster")
  p.add_argument("--out", default="kwok-scale.json")
  p.add_argument("--threads", type=int, default=32)
  p.add_argument("--window", type=float, default=60.0)
  p.add_argument("--reps", type=int, default=5)
  p.add_argument("--churn-rate", type=float, default=20.0)
  p.add_argument("--settle-timeout", type=float, default=1800.0)
  p.add_argument("--identity-refresh", type=float, default=None,
                 help="the agent's --identity-refresh, for the estimate "
                 "of its reads of kube-system/f-identities (default: "
                 "it reads it every pass)")
  p.add_argument("--identity-watch", action="store_true",
                 help="the agent watches kube-system/f-identities and "
                 "never reads it on a timer (f-agent since agent-idle)")
  args = p.parse_args(argv)
  if args.cmd == "report":
    doc = json.loads(pathlib.Path(args.file).read_text())
    # A file of several runs ({"runs": {label: run}}), or one run.
    for label, run in (doc.get("runs") or {"": doc}).items():
      if label:
        print(f"\n## {label}: {run.get('label', '')}\n")
      print(report(run))
    return 0
  env = Env(args)
  if args.cmd == "up":
    up(env)
  elif args.cmd == "down":
    down(env)
  else:
    Bench(env, args).run([int(s) for s in args.steps.split(",")])
  return 0

if __name__ == "__main__":
  sys.exit(main())
