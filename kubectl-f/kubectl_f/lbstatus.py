"""`kubectl f status`, the LoadBalancerPools: what is given out, who
announces it, and what is in the way.

From the API (the pools and their status, the LoadBalancer Services)
and from each node's agent (`lb` in its /status: whether it allocates,
and the addresses it answers ARP and neighbour solicitations for). The
problems are the cluster's: an address no node announces or two do, a
Service f should have given an address and has not, a pool that says
what is wrong with it, a default pool beside MetalLB or on a cloud.
"""

import ipaddress

from kubectl_f import kube as kube_mod

LB_CLASS = "f.einheit.dev/lb"
# A node's spec.providerID, by prefix: the clouds whose controller
# manager serves LoadBalancers with no class itself.
CLOUDS = {"gce://": "Google Cloud", "aws://": "AWS", "azure://": "Azure"}

def _contains(text, ip):
  """Whether pool entry `text` (a range, a CIDR, an address) holds
  `ip`; False for an entry that does not parse."""
  try:
    if "-" in text:
      lo, _, hi = text.partition("-")
      lo, hi = (ipaddress.ip_address(lo.strip()),
                ipaddress.ip_address(hi.strip()))
      return lo.version == ip.version and lo <= ip <= hi
    return ip in ipaddress.ip_network(text.strip(), strict=False)
  except (ValueError, TypeError):
    return False

def _pool_of(pools, address):
  try:
    ip = ipaddress.ip_address(address)
  except ValueError:
    return None
  for p in pools:
    if any(_contains(str(t), ip)
           for t in (p.get("spec") or {}).get("addresses") or ()):
      return p["metadata"]["name"]
  return None

def cloud_of(nodes):
  """The cloud the nodes run on, by their providerID, or None."""
  for n in nodes:
    provider = (n.get("spec") or {}).get("providerID") or ""
    for prefix, name in CLOUDS.items():
      if provider.startswith(prefix):
        return name
  return None

def collect(kube, rows, nodes=()):
  """The report's `loadbalancer` section, or None when the cluster has
  no LoadBalancerPool (or no such CRD): {"pools", "addresses",
  "allocator", "problems"}."""
  try:
    pools = kube.items("loadbalancerpools")
  except kube_mod.KubectlError:
    return None
  if not pools:
    return None
  pools = sorted(pools, key=lambda p: p["metadata"]["name"])
  docs = {r["node"]: (r.get("agent") or {}).get("lb") or {} for r in rows}
  announced = {}
  for node, doc in sorted(docs.items()):
    for a in doc.get("announcing") or ():
      announced.setdefault(a["address"], []).append(node)
  allocators = sorted(n for n, d in docs.items() if d.get("allocator"))
  refused = next((d["default_refused"] for d in docs.values()
                  if d.get("default_refused")), "")
  default = any((p.get("spec") or {}).get("default") for p in pools)
  problems, addresses = [], []
  for svc in kube.items("services", "*"):
    spec = svc.get("spec") or {}
    if spec.get("type") != "LoadBalancer":
      continue
    cls = spec.get("loadBalancerClass")
    if cls != LB_CLASS and not (cls is None and default and not refused):
      continue
    key = f"{svc['metadata'].get('namespace')}/{svc['metadata']['name']}"
    ingress = [i["ip"] for i in ((svc.get("status") or {}).get(
      "loadBalancer") or {}).get("ingress") or () if i.get("ip")]
    mine = [(ip, _pool_of(pools, ip)) for ip in ingress]
    mine = [(ip, pool) for ip, pool in mine if pool]
    if not mine and not ingress:
      problems.append(
        f"Service {key} has no LoadBalancer address (kubectl describe "
        f"svc -n {key.replace('/', ' ')} says why)")
    for ip, pool in mine:
      by = announced.get(ip, [])
      addresses.append({"address": ip, "service": key, "pool": pool,
                        "announced_by": by})
      if not by:
        problems.append(
          f"{ip} ({key}) is announced by no node"
          + (": no node selected by the pool has a ready endpoint of it"
             if spec.get("externalTrafficPolicy") == "Local" else ""))
      elif len(by) > 1:
        problems.append(f"{ip} ({key}) is announced by {' and '.join(by)} "
                        "at once")
  out = []
  for p in pools:
    spec, st = p.get("spec") or {}, p.get("status") or {}
    name = p["metadata"]["name"]
    out.append({"name": name, "addresses": list(spec.get("addresses") or ()),
                "default": bool(spec.get("default")),
                "used": st.get("used"), "free": st.get("free"),
                "problem": st.get("problem") or ""})
    if st.get("problem"):
      problems.append(f"LoadBalancerPool {name}: {st['problem']}")
  if not allocators:
    problems.append("no node allocates LoadBalancer addresses (the Lease "
                    "f-lb/allocator has no live holder among the agents)")
  cloud = cloud_of(nodes)
  if default and cloud:
    problems.append(
      f"a LoadBalancerPool is the default (default: true) on {cloud}, "
      "whose own controller serves Services with no loadBalancerClass: "
      "the two would write the same Services. Remove default: true and "
      f"give f's Services loadBalancerClass: {LB_CLASS}")
  return {"pools": out, "addresses": sorted(
    addresses, key=lambda a: (a["service"], a["address"])),
          "allocator": allocators[0] if allocators else None,
          "problems": problems}

def _table(rows):
  widths = [max(len(str(r[i])) for r in rows) for i in range(len(rows[0]))]
  return ["  ".join(str(c).ljust(w) for c, w in zip(r, widths)).rstrip()
          for r in rows]

def _n(value):
  return "?" if value is None else str(value)

def format_section(section):
  """The section's lines for a person: the pools, then each address
  and the node that announces it."""
  rows = [("POOL", "ADDRESSES", "DEFAULT", "USED", "FREE")]
  for p in section["pools"]:
    rows.append((p["name"], ",".join(p["addresses"]),
                 "yes" if p["default"] else "no", _n(p["used"]),
                 _n(p["free"])))
  lines = [""] + _table(rows)
  if section["addresses"]:
    rows = [("ADDRESS", "SERVICE", "POOL", "ANNOUNCED BY")]
    for a in section["addresses"]:
      rows.append((a["address"], a["service"], a["pool"],
                   ", ".join(a["announced_by"]) or "NOBODY"))
    lines += [""] + _table(rows)
  lines.append("LoadBalancer addresses are allocated by "
               + (section["allocator"] or "NOBODY"))
  return lines
