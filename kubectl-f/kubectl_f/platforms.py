"""What installing f on a kind, GKE or EKS cluster takes, decided from
what the cluster already is.

docs/gke.md and docs/eks.md are the long form; this module is the part
of them about the cluster's own objects, as code. `gather` reads the
cluster once (nodes, DaemonSets, the API server's addresses, pods
already running); `plan` is a pure function of that and the options:
the settings to render, what stops the install (`errors`), what the
user should know (`warnings`), and the steps in the cloud's console or
CLI that `kubectl f` cannot and will not take (`cloud`) -- it creates
no cloud resource and changes no cloud setting.
"""

import dataclasses
import ipaddress
import re
import urllib.parse

from kubectl_f import docs
from kubectl_f import render
from kubectl_f import versions

PLATFORMS = ("kind", "gke", "eks")
TAINT = "f.einheit.dev/agent-not-ready"
GKE_CNI_BIN = "/home/kubernetes/bin"
# What GKE itself leaves unmasqueraded (docs/gke.md, "Leaving the
# cluster"): pods keep their addresses toward the rest of the VPC.
RFC1918 = "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16"
EKS_POOL = "10.244.0.0/16"
MIN_KERNEL = (6, 6)

# Another CNI's DaemonSet, by name, and what to do about it.
OTHER_CNIS = {
  "kindnet": "kind's own CNI runs: create the cluster with "
             "`networking: {disableDefaultCNI: true}` in its config",
  "aws-node": "the Amazon VPC CNI runs (aws-node)",
  "anetd": "GKE Dataplane V2 (Cilium) runs: f needs a cluster created "
           "without --enable-dataplane-v2",
  "cilium": "Cilium runs: remove it first ("
            + docs.url("kubernetes.md", "switching-cnis") + ")",
  "calico-node": "Calico runs: remove it first (on GKE, a cluster "
                 "created without --enable-network-policy)",
  "kube-flannel-ds": "flannel runs: remove it first",
  "canal": "Canal runs: remove it first",
  "weave-net": "Weave Net runs: remove it first",
}

@dataclasses.dataclass
class Node:
  """What the install needs to know of one node."""
  name: str
  labels: dict = dataclasses.field(default_factory=dict)
  taints: tuple = ()
  provider_id: str = ""
  pod_cidrs: tuple = ()
  internal_ips: tuple = ()
  kernel: str = ""
  ready: bool = False

@dataclasses.dataclass
class Facts:
  """The cluster as the install finds it."""
  nodes: list = dataclasses.field(default_factory=list)
  # Every DaemonSet's name, any namespace.
  daemonsets: frozenset = frozenset()
  # The kubeconfig's API server URL.
  server: str = ""
  # The API server's own addresses: the `kubernetes` EndpointSlices.
  api_endpoints: tuple = ()
  # The `kubernetes` Service's ClusterIPs.
  service_ips: tuple = ()
  # Pods with an address that is not their node's: on some network
  # before f's.
  pod_network_pods: tuple = ()
  f_installed: bool = False
  # The Helm release that manages f's DaemonSet, or "" when none does.
  helm_release: str = ""
  helm_namespace: str = ""
  # The release f's DaemonSet runs (its image tag), or "" when unknown.
  f_version: str = ""

@dataclasses.dataclass
class Plan:
  """An install, decided."""
  platform: str
  settings: render.Settings
  errors: list = dataclasses.field(default_factory=list)
  warnings: list = dataclasses.field(default_factory=list)
  cloud: list = dataclasses.field(default_factory=list)
  notes: list = dataclasses.field(default_factory=list)
  # f-cni-config key -> why the install chose its value.
  reasons: dict = dataclasses.field(default_factory=dict)

def choose(p, key, value, why):
  """Set f-cni-config `key` to `value` unless it is set already (by
  --set, which wins), and say why."""
  if key not in p.settings.config:
    p.settings.config[key] = value
    p.reasons[key] = why

def helm_owner(obj):
  """(release, namespace) of the Helm release that manages `obj`, or
  ("", "")."""
  md = (obj or {}).get("metadata") or {}
  labels = md.get("labels") or {}
  ann = md.get("annotations") or {}
  release = ann.get("meta.helm.sh/release-name", "")
  if release or labels.get("app.kubernetes.io/managed-by") == "Helm":
    return (release or labels.get("app.kubernetes.io/instance") or "f",
            ann.get("meta.helm.sh/release-namespace")
            or md.get("namespace", render.NAMESPACE))
  return "", ""

def helm_refusal(facts, config):
  """Why kubectl f install leaves an install Helm manages alone, with
  the `helm upgrade` (of the release f runs) that makes the change."""
  sets = [f"config.{k}={v}" for k, v in sorted((config or {}).items())]
  return (
    f"f was installed with Helm (release {facts.helm_release} in "
    f"{facts.helm_namespace}): kubectl f install would change what Helm "
    f"manages, and the next helm upgrade would undo it. Change it with "
    f"Helm: "
    + versions.helm_upgrade(sets or ["config.KEY=VALUE"],
                            version=facts.f_version or None,
                            release=facts.helm_release,
                            namespace=facts.helm_namespace)
    + " (or --force to take it over with kubectl f)")

def node_of(obj):
  """A Node from a Node object."""
  st = obj.get("status", {})
  spec = obj.get("spec", {})
  cidrs = tuple(spec.get("podCIDRs") or (
    [spec["podCIDR"]] if spec.get("podCIDR") else []))
  return Node(
    name=obj["metadata"]["name"],
    labels=obj["metadata"].get("labels") or {},
    taints=tuple(t.get("key", "") for t in spec.get("taints") or ()),
    provider_id=spec.get("providerID", ""),
    pod_cidrs=cidrs,
    internal_ips=tuple(a["address"] for a in st.get("addresses", ())
                       if a.get("type") == "InternalIP"),
    kernel=(st.get("nodeInfo") or {}).get("kernelVersion", ""),
    ready=any(c.get("type") == "Ready" and c.get("status") == "True"
              for c in st.get("conditions", ())))

def gather(kube):
  """Facts, read from the cluster through `kube` (kube.Kubectl)."""
  nodes = [node_of(n) for n in kube.items("nodes")]
  every = kube.items("daemonsets", "*")
  daemonsets = frozenset(d["metadata"]["name"] for d in every)
  release, release_ns, running = "", "", ""
  for d in every:
    md = d["metadata"]
    if (md["name"] == render.DAEMONSET
        and md.get("namespace") == render.NAMESPACE):
      release, release_ns = helm_owner(d)
      running = versions.daemonset_version(d) or ""
  endpoints = []
  for s in kube.items("endpointslices", "default",
                      "kubernetes.io/service-name=kubernetes"):
    port = next((p.get("port") for p in s.get("ports") or ()
                 if p.get("name") in ("https", None)), 443)
    for e in s.get("endpoints") or ():
      endpoints += [(a, port) for a in e.get("addresses", ())]
  svc = kube.get("service", "kubernetes", "default") or {}
  spec = svc.get("spec", {})
  ips = tuple(spec.get("clusterIPs") or (
    [spec["clusterIP"]] if spec.get("clusterIP") else []))
  others = []
  for p in kube.items("pods", "*"):
    st = p.get("status", {})
    if (not p.get("spec", {}).get("hostNetwork") and st.get("podIP")
        and st.get("phase") == "Running"
        and st.get("podIP") != st.get("hostIP")):
      others.append(f"{p['metadata']['namespace']}/{p['metadata']['name']}")
  return Facts(nodes=nodes, daemonsets=daemonsets, server=kube.server(),
               api_endpoints=tuple(endpoints), service_ips=ips,
               pod_network_pods=tuple(others),
               f_installed=render.DAEMONSET in daemonsets,
               helm_release=release, helm_namespace=release_ns,
               f_version=running)

def detect(facts):
  """The platform the nodes' provider IDs say, or None."""
  seen = set()
  for n in facts.nodes:
    if n.provider_id.startswith("kind://"):
      seen.add("kind")
    elif n.provider_id.startswith("gce://"):
      seen.add("gke")
    elif n.provider_id.startswith("aws://"):
      seen.add("eks")
  return seen.pop() if len(seen) == 1 else None

def kernel_version(text):
  """(major, minor) of a kernel release, or None."""
  m = re.match(r"(\d+)\.(\d+)", text or "")
  return (int(m.group(1)), int(m.group(2))) if m else None

def api_of_server(url):
  """(host, port) of an API server URL."""
  u = urllib.parse.urlsplit(url)
  # As written: `hostname` would lower-case it.
  netloc = u.netloc.rsplit("@", 1)[-1]
  host = netloc[1:netloc.index("]")] if netloc.startswith("[") else (
    netloc.split(":", 1)[0])
  return host, str(u.port or 443)

def _family(cidr):
  return ipaddress.ip_network(cidr, strict=False).version

def _common(p, facts, encryption):
  """The checks every platform shares."""
  if not facts.nodes:
    p.errors.append("the cluster has no nodes")
  for name, why in sorted(OTHER_CNIS.items()):
    if name in facts.daemonsets:
      p.errors.append(why)
  if facts.helm_release:
    p.errors.append(helm_refusal(facts, p.settings.config))
  elif facts.f_installed:
    p.notes.append("f is installed already: this is an upgrade (the "
                   "DaemonSet rolls node by node; pods keep their network "
                   "through it)")
  old = sorted(n.name for n in facts.nodes
               if (kernel_version(n.kernel) or MIN_KERNEL) < MIN_KERNEL)
  if old:
    p.warnings.append(f"nodes with a kernel older than 6.6 ({', '.join(old)}"
                      f"): fd attaches with clsact there, not tcx")
  families = {_family(c) for n in facts.nodes for c in n.pod_cidrs}
  if families == {6} and p.settings.config.get("routing") == "tunnel":
    p.errors.append("an IPv6-only cluster needs routing: native (the "
                    "tunnel's underlay is IPv4)")
  if families == {4, 6}:
    p.notes.append("dual-stack: every pod gets an IPv6 address too")
  if encryption:
    p.settings.config["encryption"] = encryption
    p.reasons["encryption"] = f"--encryption {encryption}"
    p.cloud.append(f"WireGuard: the nodes must reach each other on UDP "
                   f"{p.settings.config.get('wireguard-port', '51871')} "
                   f"and have the wireguard module (Linux 5.6 and later)")
  if facts.pod_network_pods and not facts.f_installed:
    shown = ", ".join(facts.pod_network_pods[:8])
    more = len(facts.pod_network_pods) - 8
    p.warnings.append(
      f"{len(facts.pod_network_pods)} pods already run on another network "
      f"({shown}{f' and {more} more' if more > 0 else ''}); recreate them "
      f"once f is installed, or they keep it, unpoliced by f")

def _missing_taint(facts):
  # Once f runs, its agents have removed the taint from every node they
  # serve: an upgrade cannot tell an untainted node group from that.
  if facts.f_installed:
    return []
  return sorted(n.name for n in facts.nodes if TAINT not in n.taints)

def _kind(p, facts):
  proxy = "kube-proxy" in facts.daemonsets
  choose(p, "nodeports", "1",
         "f translates NodePorts; " + ("kube-proxy's rules then see "
                                       "them translated" if proxy else
                                       "kube-proxy is absent"))
  if not proxy:
    if not facts.api_endpoints:
      p.errors.append("no kube-proxy, and the `kubernetes` EndpointSlice "
                      "names no API server address for the agents' seed")
    else:
      host, port = facts.api_endpoints[0]
      why = ("the API server's address, for a new node's agent: without "
             "kube-proxy nothing translates the `kubernetes` Service yet")
      choose(p, "api-host", str(host), why)
      choose(p, "api-port", str(port), "the API server's port, as api-host")
      p.notes.append(f"no kube-proxy: f translates every Service; a new "
                     f"node's agent first reaches the API at {host}:{port}")
  if p.settings.config.get("encryption") == "wireguard":
    p.warnings.append("kind's nodes share this machine's kernel: it needs "
                      "the wireguard module (sudo modprobe wireguard)")
  for n in facts.nodes:
    if not n.pod_cidrs:
      p.errors.append(f"node {n.name} has no podCIDR: create the cluster "
                      f"with a podSubnet (kind's default has one)")

def _gke(p, facts):
  p.settings.cni_bin_dir = GKE_CNI_BIN
  choose(p, "routes", "0", "GKE's VPC routes each node's pod range "
         "(alias IPs); f adds no routes")
  choose(p, "nodeports", "1", "f translates NodePorts before kube-proxy's "
         "rules, which GKE keeps, see them")
  choose(p, "cluster-cidrs", RFC1918, "pods keep their addresses toward "
         "the rest of the VPC, as GKE's own masquerade does")
  missing = _missing_taint(facts)
  if missing:
    pools = sorted({facts_label(facts, n, "cloud.google.com/gke-nodepool")
                    for n in missing})
    for pool in pools:
      p.cloud.append(
        f"taint node pool {pool}'s new nodes until f runs on them "
        f"({docs.url('gke.md', 'why-the-taint')}): gcloud container "
        f"node-pools "
        f"update {pool} --cluster <cluster> --location <location> "
        f"--node-taints {TAINT}=true:NoExecute")
  p.notes.append("kube-proxy stays, as GKE manages it; f translates "
                 "Services before its rules see a packet")
  if p.settings.config.get("encryption") == "wireguard":
    p.warnings.append("encryption: wireguard has not been run on GKE yet "
                      f"({docs.url('gke.md')})")
  for n in facts.nodes:
    if not n.pod_cidrs:
      p.errors.append(f"node {n.name} has no podCIDR: f needs a "
                      f"VPC-native cluster (--enable-ip-alias)")

def facts_label(facts, name, key):
  """A node's label, or "<unknown>"."""
  for n in facts.nodes:
    if n.name == name:
      return n.labels.get(key, "<unknown>")
  return "<unknown>"

def _overlaps(pool, addresses):
  net = ipaddress.ip_network(pool, strict=False)
  out = []
  for a in addresses:
    try:
      if ipaddress.ip_address(a) in net:
        out.append(a)
    except ValueError:
      continue
  return out

def _eks(p, facts, pool):
  cfg = p.settings.config
  choose(p, "routing", "tunnel", "EKS's VPC routes no pod ranges between "
         "the nodes")
  choose(p, "pod-cidr-pool", pool or EKS_POOL,
         ("--pod-cidr-pool" if pool else "EKS gives nodes no podCIDR; "
          "each node's agent claims one from this pool"))
  choose(p, "nodeports", "1", "f translates NodePorts; kube-proxy is "
         "removed on EKS")
  host, port = api_of_server(facts.server)
  if host and "api-host" not in cfg:
    why = ("the API server from your kubeconfig: a new node's agent "
           "reaches it before f translates the `kubernetes` Service")
    choose(p, "api-host", host, why)
    choose(p, "api-port", port, "the API server's port, as api-host")
  cluster = next((n.labels.get("alpha.eksctl.io/cluster-name")
                  for n in facts.nodes
                  if n.labels.get("alpha.eksctl.io/cluster-name")),
                 "<cluster>")
  if "aws-node" in facts.daemonsets:
    p.cloud.append(
      f"remove the VPC CNI: aws eks delete-addon --cluster-name {cluster} "
      f"--addon-name vpc-cni; then on every node that ran it: iptables -t "
      f"nat -F AWS-SNAT-CHAIN-0; iptables -t nat -F AWS-CONNMARK-CHAIN-0 "
      f"({docs.url('eks.md', '3-an-existing-cluster-the-vpc-cni')})")
  if "kube-proxy" in facts.daemonsets:
    p.errors.append("kube-proxy runs; with routing: tunnel it is in the "
                    f"way ({docs.url('eks.md', 'kube-proxy')})")
    p.cloud.append(
      f"remove kube-proxy: aws eks delete-addon --cluster-name {cluster} "
      f"--addon-name kube-proxy, then kube-proxy --cleanup on each node "
      f"({docs.url('eks.md', '5-an-existing-cluster-kube-proxy')})")
  try:
    hits = _overlaps(cfg["pod-cidr-pool"],
                     [a for n in facts.nodes for a in n.internal_ips]
                     + list(facts.service_ips))
  except ValueError as exc:
    p.errors.append(f"pod-cidr-pool {cfg['pod-cidr-pool']}: {exc}")
    hits = []
  if hits:
    p.errors.append(f"pod-cidr-pool {cfg['pod-cidr-pool']} overlaps "
                    f"addresses the cluster uses ({', '.join(hits[:4])}); "
                    f"choose another with --pod-cidr-pool")
  ids = []
  region = "<region>"
  for n in facts.nodes:
    m = re.match(r"aws:///([^/]+)/(i-[0-9a-f]+)", n.provider_id)
    if m:
      ids.append(m.group(2))
      region = re.sub(r"[a-z]$", "", m.group(1))
  if cfg.get("encryption") == "wireguard":
    # Every packet with a pod's address crosses between the nodes inside
    # WireGuard, the NodePort reply included since 0.10.0's handoff:
    # verified on EKS with the check on (docs/eks.md, "With WireGuard").
    p.notes.append("encryption: wireguard: the nodes' source/destination "
                   "check can stay on ("
                   + docs.url("eks.md", "with-wireguard") + ")")
  else:
    p.cloud.append(
      "turn the source/destination check off on every node's instance, "
      "and on every node the group adds later ("
      + docs.url("eks.md", "why-the-sourcedestination-check-goes") + "): "
      + (f"for i in {' '.join(ids)}; do aws ec2 modify-instance-attribute "
         f"--region {region} --no-source-dest-check --instance-id $i; done"
         if ids else "aws ec2 modify-instance-attribute "
         "--no-source-dest-check --instance-id <id>"))
  missing = _missing_taint(facts)
  if missing:
    p.cloud.append(
      f"taint every node group's nodes until f runs on them: "
      f"`taints: [{{key: {TAINT}, value: \"true\", effect: NoExecute}}]` "
      f"and maxPodsPerNode: 110 in eksctl's managedNodeGroups "
      f"({docs.url('eks.md', '1-the-cluster')})")

def plan(platform, facts, encryption=None, config=None, image="",
         compiler_image="", pod_cidr_pool=None):
  """The install of f on `facts`' cluster as `platform`."""
  if platform not in PLATFORMS:
    raise ValueError(f"platform {platform!r}: one of {PLATFORMS}")
  settings = render.Settings(config=dict(config or {}), image=image,
                             compiler_image=compiler_image)
  p = Plan(platform, settings)
  seen = detect(facts)
  if seen and seen != platform:
    p.warnings.append(f"the nodes look like {seen}'s, not {platform}'s")
  _common(p, facts, encryption)
  if platform == "kind":
    _kind(p, facts)
  elif platform == "gke":
    _gke(p, facts)
  else:
    _eks(p, facts, pod_cidr_pool)
  try:
    settings.check()
  except ValueError as exc:
    p.errors.append(str(exc))
  return p
