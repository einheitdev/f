#!/usr/bin/env python3
"""Direct server return for NodePorts on kind: a client that is no node.

Against a two-node kind cluster already running f with `nodeports: "1"`
and `nodeport-mode: dsr` (tests/e2e/kind_conformance.py `--set
nodeport-mode=dsr`, without `--delete`), checks, printing a transcript:

  1. every node says it reads the option (`f.einheit.dev/dsr: on`);
  2. a container on kind's network that is no node reaches a NodePort
     (`externalTrafficPolicy: Cluster`) on the control-plane node whose
     one backend is on the worker, and the backend sees the container's
     own address: only direct server return gives a `Cluster` NodePort's
     backend on another node the client's address;
  3. the same NodePort on the worker's own address (a local backend) is
     answered, the client's address seen, as before;
  4. UDP to the NodePort on the control-plane node is answered from it;
  5. on a dual-stack cluster, the NodePort on the control-plane node's
     IPv6 address is answered and the backend sees that node: IPv6 keeps
     snat_remote.

Never touches the machine's own network: the client is a container on
kind's docker network.
"""

import argparse
import json
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402

NS = "dsr-check"


def workloads(worker):
  """A netexec backend on the worker and its NodePort Service, both
  families where the cluster has them."""
  return {"apiVersion": "v1", "kind": "List", "items": [
    {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": NS}},
    {"apiVersion": "v1", "kind": "Pod",
     "metadata": {"name": "backend", "namespace": NS,
                  "labels": {"app": "backend"}},
     "spec": {"nodeName": worker,
              "tolerations": [{"operator": "Exists"}],
              "containers": [{
                "name": "c", "image": base.AGNHOST,
                "args": ["netexec", "--http-port=8080", "--udp-port=8081"],
                "readinessProbe": {"httpGet": {"path": "/healthz",
                                               "port": 8080},
                                   "periodSeconds": 2}}]}},
    {"apiVersion": "v1", "kind": "Service",
     "metadata": {"name": "web", "namespace": NS},
     "spec": {"type": "NodePort", "selector": {"app": "backend"},
              "ipFamilyPolicy": "PreferDualStack",
              "externalTrafficPolicy": "Cluster",
              "ports": [{"name": "http", "port": 80, "targetPort": 8080,
                         "protocol": "TCP"},
                        {"name": "udp", "port": 81, "targetPort": 8081,
                         "protocol": "UDP"}]}}]}


# A UDP datagram to <host> <port>: netexec answers `clientip` with the
# address it saw. Prints "<own address> <what it saw> <answered from>".
UDP = r"""
import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.settimeout(3)
s.connect((sys.argv[1], int(sys.argv[2])))
s.send(b"clientip")
try:
  data, peer = s.recvfrom(2048)
  print(s.getsockname()[0], data.decode(), f"{peer[0]}:{peer[1]}")
except OSError:
  print(s.getsockname()[0], "-", "-")
"""


def client(run, image, script):
  """Run `script` (sh) in a throwaway container on kind's network; its
  stdout."""
  return run.sh("docker", "run", "--rm", "--network", "kind",
                "--entrypoint", "sh", image, "-c", script,
                check=False).strip()


def main():
  """Parse arguments, run the checks, print a verdict per check."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--kubeconfig", required=True)
  ap.add_argument("--client-image", default="kindest/node:v1.37.0",
                  help="an image on the host with curl and a shell")
  ap.add_argument("--python-image", required=True,
                  help="an image on the host with python3 (the compiler "
                       "image)")
  args = ap.parse_args()
  kubeconfig = pathlib.Path(args.kubeconfig).resolve()
  run = base.Run("", args.kubectl, kubeconfig, "")
  results = {}
  nodes = run.kj("get", "nodes")["items"]
  notes = {n["metadata"]["name"]: n["metadata"].get("annotations", {}).get(
    "f.einheit.dev/dsr", "") for n in nodes}
  results["1. every node says it reads the option"] = (
    all(v == "on" for v in notes.values()), str(notes))
  cp = next(n for n in nodes if "node-role.kubernetes.io/control-plane"
            in n["metadata"].get("labels", {}))
  worker = next(n for n in nodes if n is not cp)

  def addr(node, family):
    return next((a["address"] for a in node["status"]["addresses"]
                 if a["type"] == "InternalIP"
                 and (":" in a["address"]) == (family == 6)), None)
  run.k("apply", "-f", "-", stdin=json.dumps(workloads(
    worker["metadata"]["name"])))
  base.wait("the backend ready", lambda: base.pods(run, NS, "app=backend"),
            timeout=180)
  svc = run.kj("get", "service", "-n", NS, "web")
  ports = {p["name"]: p["nodePort"] for p in svc["spec"]["ports"]}
  time.sleep(3)
  cp4, w4, cp6 = addr(cp, 4), addr(worker, 4), addr(cp, 6)

  def fetch(host, port):
    return ("ip -4 -o addr show eth0 | awk '{print $4}' | cut -d/ -f1; "
            f"curl -s --max-time 5 http://{host}:{port}/clientip; echo")

  out = client(run, args.client_image, fetch(cp4, ports["http"]))
  me, _, seen = out.partition("\n")
  results["2. a client off the cluster reaches the control-plane node's "
          "NodePort, backend on the worker, and is seen as itself"] = (
    bool(me) and seen.split(":")[0] == me,
    f"client {me}, backend saw {seen!r}, via {cp4}:{ports['http']}")

  out = client(run, args.client_image, fetch(w4, ports["http"]))
  me, _, seen = out.partition("\n")
  results["3. the worker's own NodePort (a local backend) sees the "
          "client too"] = (bool(me) and seen.split(":")[0] == me,
                           f"client {me}, backend saw {seen!r}")

  out = run.sh("docker", "run", "--rm", "--network", "kind",
               "--entrypoint", "python3", args.python_image, "-c",
               UDP, cp4, str(ports["udp"]), check=False).strip()
  me, _, rest = out.partition(" ")
  seen, _, frm = rest.partition(" ")
  results["4. UDP to the control-plane node's NodePort is answered from "
          "it, and the backend sees the client"] = (
    bool(me) and seen.split(":")[0] == me
    and frm == f"{cp4}:{ports['udp']}",
    f"client {me}, backend saw {seen!r}, answered from {frm!r}")

  if cp6:
    out = client(run, args.client_image,
                 f"curl -s --max-time 5 http://[{cp6}]:{ports['http']}"
                 f"/clientip")
    seen = out.rsplit(":", 1)[0].strip("[]")
    results["5. IPv6 keeps snat: the backend sees the control-plane "
            "node"] = (seen == cp6, f"backend saw {out!r}, node {cp6}")
  run.k("delete", "namespace", NS, "--wait=false", check=False)
  ok = True
  print()
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
