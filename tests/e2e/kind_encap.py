#!/usr/bin/env python3
"""Encapsulation in a real cluster: kind, two nodes, `routing: tunnel`.

Creates a kind cluster with `disableDefaultCNI: true` and
`kubeProxyMode: none`, deploys deploy/k8s/f-cni.yaml with `routing:
tunnel`, the API server's address and NodePorts on (masquerade is on by
default), starts "the internet" (a container on kind's docker network),
and checks, printing a transcript:

  1. every node made its VXLAN device (collect_md, UDP 8472, the MTU of
     its eth0 less 50), routes the other node's podCIDR into it, gives
     pods that MTU, and holds the node map;
  2. pod identities are the cluster's: kube-system/f-identities numbers
     every label set, and every node's ipcache gives every pod the same
     number;
  3. pod -> pod across the nodes by IP, ClusterIP and DNS;
  4. tcpdump on a node's eth0 while a pod talks to a pod on the other
     node: VXLAN on UDP 8472 between the nodes' addresses, the VNI the
     sender's identity, and no packet from a pod to a pod outside it (a
     pod's packets to another node's own address, the API server's,
     leave natively by design: kubernetes-internals.md, "Not done yet,
     in detail", the tunnel on a network that checks sources);
  5. Services and masquerade still work: a pod reaches the internet host
     from its node's address; a NodePort with externalTrafficPolicy
     Cluster via the node without the backend reaches it across the
     tunnel;
  6. a NetworkPolicy by identity across the nodes: frontend reaches the
     server, other does not, on the same node and across;
  7. ... judged on the identity the tunnel carried: the server's node's
     ipcache rewritten to swap the two clients' identities changes
     nothing across the nodes;
  8. 2 MB across the tunnel at the pods' MTU;
  9. none of it compiled: no reload after the policy's.

tcpdump runs on this machine inside a kind node's network namespace
(`nsenter -n`, as root): it changes nothing there. Nothing else touches
the machine's own network. `--delete` removes the cluster and the
internet container. `--node-storage DIR` keeps each node's containerd
in DIR/<role> (as kind_cni.py does), not in docker's storage: two nodes
each unpacking the compiler image fill a nearly full /var.
"""

import argparse
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_masq as masq  # noqa: E402
import kind_services as svc  # noqa: E402

REPO = base.REPO
AGNHOST = base.AGNHOST
NODEPORT = 30092
SINK_PORT = 9000
# kind's pod range.
POD_NET = "10.244.0.0/16"


def workloads(nodes):
  """A server on the second node behind a NodePort Service, a frontend
  and an `other` client on each node, and a sink for the bulk check."""
  server_node = nodes[1]
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": "demo"}}]
  for name, node, labels, args in (
      ("server", server_node, {"app": "server"},
       ["netexec", "--http-port=80"]),
      ("sink", server_node, {"app": "sink"}, None)):
    container = {"name": "c", "image": AGNHOST}
    if args:
      container["args"] = args
    else:
      container["command"] = [
        "busybox", "sh", "-c",
        f"while true; do busybox nc -l -p {SINK_PORT} | busybox wc -c "
        ">> /tmp/n; done"]
    docs.append({
      "apiVersion": "v1", "kind": "Pod",
      "metadata": {"name": name, "namespace": "demo", "labels": labels},
      "spec": {"nodeName": node, "tolerations": [{"operator": "Exists"}],
               "containers": [container]}})
  docs.append({
    "apiVersion": "v1", "kind": "Service",
    "metadata": {"name": "server", "namespace": "demo"},
    "spec": {"type": "NodePort", "externalTrafficPolicy": "Cluster",
             "selector": {"app": "server"},
             "ports": [{"port": 80, "targetPort": 80,
                        "nodePort": NODEPORT}]}})
  for role in ("frontend", "other"):
    for i, node in enumerate(nodes):
      docs.append({
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"name": f"{role}-{i}", "namespace": "demo",
                     "labels": {"role": role}},
        "spec": {"nodeName": node,
                 "tolerations": [{"operator": "Exists"}],
                 "containers": [{"name": "c", "image": AGNHOST,
                                 "args": ["netexec", "--http-port=8080"]}]}})
  return {"apiVersion": "v1", "kind": "List", "items": docs}


def node_sh(docker, node, *argv):
  """A command in kind node container `node`; its stdout."""
  r = subprocess.run([docker, "exec", node, *argv], capture_output=True,
                     text=True, check=False)
  return r.stdout


def f_pod(run, node):
  """The f DaemonSet pod on `node`."""
  for p in run.kj("get", "pods", "-n", "kube-system", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    if p["spec"]["nodeName"] == node:
      return p["metadata"]["name"]
  raise RuntimeError(f"no f pod on {node}")


def table(run, node, name):
  """A table's file on `node`: {key: value}."""
  text = run.k("exec", "-n", "kube-system", f_pod(run, node), "-c", "fd",
               "--", "cat", f"/var/lib/f/tables/{name}.txt", quiet=True,
               check=False)
  out = {}
  for line in text.splitlines():
    line = line.split("#", 1)[0].strip()
    if line:
      parts = line.split()
      out[parts[0]] = parts[1] if len(parts) > 1 else None
  return out


def fd_batch(run, node, ops):
  """`table batch` on `node`'s fd, through the agent's own client."""
  # The agent's modules, where its launcher finds them.
  code = ("import json, sys; sys.path.insert(0, '/usr/lib/f/python'); "
          "from f_agent import fdctl; "
          "print(json.dumps(fdctl.FdClient('/run/f/control.sock')"
          ".table_batch(json.loads(sys.argv[1]))))")
  out = run.k("exec", "-n", "kube-system", f_pod(run, node), "-c", "agent",
              "--", "python3", "-c", code, json.dumps(ops), quiet=True)
  return json.loads(out)


def clear_filter(pod_net):
  """tcpdump's filter for a pod-to-pod packet outside the tunnel. A
  pod's packets to another node's own address (the API server's, which
  pods such as CoreDNS reach from time to time) leave natively by
  design, so a filter on the pod range alone failed on whichever
  capture caught one."""
  return f"src net {pod_net} and dst net {pod_net}"


def tcpdump(docker, node, seconds, bpf_filter, count=40):
  """Start tcpdump on `node`'s eth0, in its namespace; call the result
  for the lines it printed."""
  pid = json.loads(subprocess.run(
    [docker, "inspect", node], capture_output=True, text=True,
    check=True).stdout)[0]["State"]["Pid"]
  argv = ["sudo", "-n", "timeout", str(seconds), "nsenter", "-t", str(pid),
          "-n", "tcpdump", "-i", "eth0", "-nn", "-l", "-T", "vxlan", "-c",
          str(count),
          bpf_filter]
  print("$", " ".join(argv), flush=True)
  proc = subprocess.Popen(argv, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, text=True)
  time.sleep(1.0)

  def done():
    out, _ = proc.communicate(timeout=seconds + 10)
    return [ln for ln in out.splitlines() if ln.strip()]
  return done


def scenario(run, results, docker, internet_ip):
  """Every check, into `results`."""
  items = run.kj("get", "nodes")["items"]
  nodes = sorted(n["metadata"]["name"] for n in items)
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  node_ips = {n["metadata"]["name"]: next(
    a["address"] for a in n["status"]["addresses"]
    if a["type"] == "InternalIP") for n in items}
  cidrs = {n["metadata"]["name"]: n["spec"].get("podCIDR") for n in items}

  run.k("apply", "-f", "-", stdin=json.dumps(workloads(nodes)))
  base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 6,
            timeout=300)
  demo = base.pods(run, "demo")
  ip_of = {name: ip for name, (ip, _n) in demo.items()}
  node_of = {name: n for name, (_ip, n) in demo.items()}

  # 1. The device, its routes, the pods' MTU, the node map.
  devs, routes, maps = {}, {}, {}
  for n in nodes:
    link = json.loads(node_sh(docker, n, "ip", "-j", "-d", "link", "show",
                              "f_vxlan") or "[{}]")[0]
    eth0 = json.loads(node_sh(docker, n, "ip", "-j", "link", "show",
                              "eth0"))[0]
    info = (link.get("linkinfo") or {}).get("info_data") or {}
    devs[n] = (link.get("mtu"), eth0["mtu"], info.get("external"),
               info.get("port"))
    routes[n] = node_sh(docker, n, "ip", "-4", "route", "show", "proto",
                        "249").strip()
    maps[n] = table(run, n, "nodes")
  pod_mtu = {name: run.k("exec", "-n", "demo", name, "--", "busybox",
                         "cat", "/sys/class/net/eth0/mtu",
                         quiet=True).strip()
             for name in ("frontend-0", "frontend-1")}
  want_map = {**{c: node_ips[n] for n, c in cidrs.items()},
              **{f"{a}/32": a for a in node_ips.values()}}
  print(f"\ndevices (mtu, eth0 mtu, external, port): {devs}")
  print(f"routes: {routes}\nnode maps: {maps}\npods' MTU: {pod_mtu}")
  results["1. every node made f_vxlan (collect_md, udp 8472, eth0's MTU "
          "less 50), routes the other podCIDR into it, gives pods that "
          "MTU, and holds the node map"] = (
    all(d[0] == d[1] - 50 and d[2] and d[3] == 8472 for d in devs.values())
    and all(f"{cidrs[o]} dev f_vxlan" in routes[n]
            for n in nodes for o in nodes if o != n)
    and all(int(m) == devs[nodes[0]][0] for m in pod_mtu.values())
    and all(m == want_map for m in maps.values()),
    f"devices {devs}; pods' MTU {pod_mtu}")

  # 2. One numbering, everywhere.
  cm = run.kj("get", "configmap", "-n", "kube-system", "f-identities")
  numbered = {k: v for k, v in cm["data"].items() if k != "next"}
  caches = {n: table(run, n, "ipcache") for n in nodes}
  ident_of = {}
  agree = True
  for name, ip in ip_of.items():
    seen = {caches[n].get(f"{ip}/32") for n in nodes}
    agree &= len(seen) == 1 and None not in seen
    ident_of[name] = next(iter(seen))
  print(f"\nf-identities: {len(numbered)} label sets, next "
        f"{cm['data'].get('next')}")
  print(f"identities by pod: {ident_of}")
  results["2. pod identities are the cluster's: f-identities numbers "
          "them, and every node's ipcache agrees"] = (
    agree and len(numbered) >= 3
    and {str(v) for v in ident_of.values()} <= set(numbered.values()),
    f"{len(numbered)} label sets numbered; {ident_of}")

  # 3. Across the nodes by IP, ClusterIP and DNS.
  clients = [c for c in demo if c.startswith(("frontend", "other"))]
  svc_ip = run.kj("get", "svc", "-n", "demo", "server")["spec"]["clusterIP"]
  far = [c for c in clients if node_of[c] != node_of["server"]]
  by_ip = {c: base.connects(run, c, ip_of["server"]) for c in clients}
  by_svc = {c: base.connects(run, c, svc_ip) for c in clients}
  by_dns = {c: base.connects(run, c, "server.demo.svc.cluster.local")
            for c in clients}
  results["3. pod -> pod across the nodes by IP, ClusterIP and DNS"] = (
    all(by_ip.values()) and all(by_svc.values()) and all(by_dns.values())
    and bool(far),
    f"by IP {by_ip}; ClusterIP {svc_ip} {by_svc}; DNS {by_dns}; "
    f"cross-node clients {far}")

  # 4. What the wire between the nodes carries.
  client = next(c for c in far if c.startswith("frontend"))
  vx = tcpdump(docker, node_of[client], 12, "udp port 8472", count=20)
  plain = tcpdump(docker, node_of[client], 12, clear_filter(POD_NET),
                  count=20)
  for _ in range(3):
    base.connects(run, client, ip_of["server"])
  vx_lines, plain_lines = vx(), plain()
  print(f"\ntcpdump -i eth0 udp port 8472 on {node_of[client]}:")
  for line in vx_lines[:8]:
    print("  " + line)
  print(f"tcpdump -i eth0 {clear_filter(POD_NET)} on {node_of[client]}: "
        f"{len(plain_lines)} packets")
  for line in plain_lines[:4]:
    print("  " + line)
  # tcpdump prints the outer header with the VNI, then the inner
  # packet on the next line.
  pairs = []
  for i, line in enumerate(vx_lines):
    m = re.search(r"IP (\S+?)\.\d+ > (\S+?)\.8472: VXLAN.*vni (\d+)",
                  line)
    if m and i + 1 < len(vx_lines):
      pairs.append((m.group(1), m.group(2), int(m.group(3)),
                    vx_lines[i + 1]))
  out_vni = [vni for _s, _d, vni, inner in pairs
             if f"{ip_of[client]}." in inner
             and f"> {ip_of['server']}." in inner]
  ends = {node_ips[node_of[client]], node_ips[node_of["server"]]}
  between = bool(pairs) and all({s, d} == ends for s, d, _v, _i in pairs)
  results["4. on the node's eth0, the cross-node traffic is VXLAN between "
          "the nodes, VNI = the sender's identity, and no pod-to-pod "
          "packet travels outside it"] = (
    bool(out_vni) and set(out_vni) == {int(ident_of[client])} and between
    and not plain_lines,
    f"{len(vx_lines)} VXLAN packets, VNIs from {client} {sorted(set(out_vni))} "
    f"(its identity {ident_of[client]}), {len(plain_lines)} un-encapsulated "
    f"pod-to-pod packets")

  # 5. Services and masquerade, through the tunnel.
  f_far = next(c for c in far if c.startswith("frontend"))
  seen = masq.peer(masq.http(run, f_far,
                             f"http://{internet_ip}:8080/clientip"))
  near = node_of["server"]
  away = next(n for n in nodes if n != near)
  np = masq.outside(docker, f"http://{node_ips[away]}:{NODEPORT}/hostname")
  results["5. masquerade and a NodePort to the other node's backend still "
          "work"] = (
    seen[0] == node_ips[node_of[f_far]] and np == "server",
    f"internet host saw {seen} (node {node_ips[node_of[f_far]]}); NodePort "
    f"via {away} answered by {np!r}")

  # 6. A NetworkPolicy by identity, across the nodes.
  r0 = base.reloads(run)
  p0 = base.in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(base.POLICY))
  base.wait("the policy in force on every node",
            lambda: all(base.in_force(run)[n] >= p0[n] + 1 for n in p0),
            timeout=120)
  time.sleep(1)
  policed = {c: base.connects(run, c, ip_of["server"]) for c in clients}
  r1 = base.reloads(run)
  results["6. a NetworkPolicy by identity: frontend reaches the server, "
          "other does not, on its node and across"] = (
    policed == {c: c.startswith("frontend") for c in clients}
    and r1 == r0, f"{policed}; reloads {r0} -> {r1}")

  # 7. The carried identity decides, not the server node's ipcache.
  server_node = node_of["server"]
  f_far = next(c for c in far if c.startswith("frontend"))
  o_far = next(c for c in far if c.startswith("other"))
  swap = [{"op": "add", "table": "ipcache", "entries": [
    f"{ip_of[f_far]}/32={ident_of[o_far]}",
    f"{ip_of[o_far]}/32={ident_of[f_far]}"]}]
  wrote = fd_batch(run, server_node, swap)
  swapped = {c: base.connects(run, c, ip_of["server"])
             for c in (f_far, o_far)}
  # Put it back: the agent writes what changes in its own model of fd,
  # and does not read fd's tables back to undo somebody else's write.
  fd_batch(run, server_node, [{"op": "add", "table": "ipcache", "entries": [
    f"{ip_of[f_far]}/32={ident_of[f_far]}",
    f"{ip_of[o_far]}/32={ident_of[o_far]}"]}])
  results["7. ... judged on the identity the tunnel carried: the server's "
          "node's ipcache swapping the two far clients changes nothing"] = (
    not wrote.get("error") and swapped == {f_far: True, o_far: False},
    f"swap written {not wrote.get('error')}; {swapped}")

  # 8. Bulk across the tunnel.
  sent = subprocess.run(
    [run.kubectl, "exec", "-n", "demo", f_far, "--", "busybox", "sh", "-c",
     f"busybox head -c 2000000 /dev/zero | busybox nc -w 3 "
     f"{ip_of['sink']} {SINK_PORT}"], capture_output=True, text=True,
    env=run.env(), check=False)
  time.sleep(1)
  # The sink appends each connection's count: the last line is ours.
  got = run.k("exec", "-n", "demo", "sink", "--", "busybox", "tail", "-n",
              "1", "/tmp/n", quiet=True, check=False).strip()
  results["8. 2 MB across the tunnel at the pods' MTU"] = (
    got == "2000000", f"sender rc {sent.returncode}, sink counted {got}")

  r2 = base.reloads(run)
  results["9. none of it compiled after the policy"] = (
    r2 == r1, f"reloads after the policy {r1}, at the end {r2}")


def deploy(run, args, work):
  """The cluster, the internet, and f in tunnel mode."""
  if args.node_storage:
    for role in ("control-plane", "worker"):
      (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                     exist_ok=True)
  (work / "kind.yaml").write_text(
    masq.storage(svc.KIND_CONFIG, args.node_storage))
  run.sh(args.kind, "create", "cluster", "--name", args.name,
         "--config", work / "kind.yaml", "--kubeconfig",
         work / "kubeconfig")
  run.sh(args.kind, "load", "docker-image", "--name", args.name,
         args.image.split("/")[-1], args.compiler_image.split("/")[-1])
  masq.INTERNET = masq.internet_name(args.name)
  run.sh(args.docker, "rm", "-f", masq.INTERNET, check=False, quiet=True)
  run.sh(args.docker, "run", "-d", "--name", masq.INTERNET, "--network",
         "kind", AGNHOST, "netexec", "--http-port=8080")
  cp = next(n for n in run.kj("get", "nodes")["items"]
            if "node-role.kubernetes.io/control-plane"
            in n["metadata"].get("labels", {}))
  api = next(a["address"] for a in cp["status"]["addresses"]
             if a["type"] == "InternalIP")
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  assert anchor in manifest
  manifest = manifest.replace(anchor, anchor + (
    f'  api-host: "{api}"\n  api-port: "6443"\n  nodeports: "1"\n'
    '  routing: tunnel\n'))
  run.k("apply", "-f", "-", stdin=manifest)

def main():
  """Create the cluster and the internet, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-encap")
  ap.add_argument("--image", default="docker.io/library/f:encap-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:encap-dev")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster and the internet exist and f is "
                       "deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the internet at the end")
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd (its images) under "
                       "this directory rather than in docker's storage")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    if not args.reuse:
      deploy(run, args, work)
    internet_ip = json.loads(run.sh(
      args.docker, "inspect", masq.INTERNET, quiet=True))[0][
        "NetworkSettings"]["Networks"]["kind"]["IPAddress"]
    scenario(run, results, args.docker, internet_ip)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      run.sh(args.docker, "rm", "-f", masq.INTERNET, check=False)
  print()
  ok = len(results) == 9
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
