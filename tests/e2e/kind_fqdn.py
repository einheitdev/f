#!/usr/bin/env python3
"""FQDNPolicy on kind: egress to DNS names, learned in the datapath.

docs/kubernetes.md, "Egress to DNS names". Creates a dual-stack kind
cluster with no other CNI (or uses one), deploys deploy/k8s/f-cni.yaml
-- the FQDNPolicy CRD with it -- with `fqdn-ttl-min: "5"`, and serves
names from a test zone that never leaves the machine: CoreDNS (the
cluster's DNS, kube-system/kube-dns) is given `example.test` (TTL 10 s)
and `long.test` (TTL 300 s) from its `hosts` plugin, naming two web
servers that run as containers on kind's docker network -- outside the
cluster, reached through the nodes' masquerade, as an internet service
would be. Then, printing a transcript:

  F1. the CRD is served; the first FQDNPolicy is in force on every
      node, at one compile per node (its tables and rules join the
      text), and the text compiles no more after it;
  F2. the frontend pods it selects are refused web-a before they asked
      DNS, in both families; a pod it does not select reaches it;
  F3. the selected pods may still ask the cluster's DNS: their answers
      come;
  F4. after asking for www.example.test (A and AAAA) a frontend pod
      reaches web-a over IPv4 and IPv6; the frontend pod on the other
      node, which asked nothing yet, is still refused, and reaches it
      once it has asked itself;
  F5. the policy's port only: web-a's port 8080 is refused;
  F6. a name the policy does not list (evil.example.test, also web-b)
      admits nothing; a name its wildcard covers (api.svc.example.test)
      admits web-b;
  F7. past the answer's TTL (10 s) a new connection is refused, and
      asking again admits it;
  F8. an answer of 300 s learned before an agent restart, and one
      before an fd restart, still admits after each, with no compile;
  F9. a changed FQDNPolicy (one more name) is in force with no compile;
  F10. the FQDNPolicy deleted: the frontend pods are open again.

Never touches the machine's own network: everything runs inside kind's
node containers and two containers on kind's network. `--node-storage
DIR` keeps each node's containerd in DIR (written as root; `sudo rm -rf`
it afterwards). `--delete` removes the cluster and the web servers.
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
import kind_dualstack as dual  # noqa: E402

REPO = base.REPO
WEB = ("fqdn-web-a", "fqdn-web-b")
POLICY = {
  "apiVersion": "f.einheit.dev/v1alpha1", "kind": "FQDNPolicy",
  "metadata": {"name": "frontend-out", "namespace": "demo"},
  "spec": {
    "podSelector": {"matchLabels": {"role": "frontend"}},
    "egress": [{"names": ["www.example.test", "*.svc.example.test",
                          "www.long.test"],
                "ports": [{"protocol": "TCP", "port": 80}]}]}}
SERVE = ("python3 -m http.server 80 --bind :: >/dev/null 2>&1 & "
         "python3 -m http.server 8080 --bind :: >/dev/null 2>&1 & wait")
# The same two ports from agnhost, which the nodes' test pods use anyway:
# no image of f's needs to be in docker's own storage for the servers.
SERVE_AGNHOST = ("/agnhost netexec --http-port=80 --udp-port=-1 & "
                 "/agnhost netexec --http-port=8080 --udp-port=-1 & wait")


def serve_command(image):
  """What serves HTTP on 80 and 8080 in `image`: agnhost's netexec in an
  agnhost image, else Python's http.server (the compiler image's)."""
  return SERVE_AGNHOST if "agnhost" in image else SERVE


def web_servers(run, docker, image):
  """Start the two web servers on kind's network: name -> (v4, v6)."""
  out = {}
  for name in WEB:
    subprocess.run([docker, "rm", "-f", name], capture_output=True,
                   check=False)
    run.sh(docker, "run", "-d", "--name", name, "--network", "kind",
           "--entrypoint", "sh", image, "-c", serve_command(image))
  for name in WEB:
    info = json.loads(run.sh(docker, "inspect", name, quiet=True))[0]
    net = info["NetworkSettings"]["Networks"]["kind"]
    out[name] = (net["IPAddress"], net.get("GlobalIPv6Address") or "")
  print(f"web servers: {out}")
  return out


def corefile(run, web):
  """CoreDNS serves the test zones from its `hosts` plugin."""
  cm = run.kj("get", "configmap", "-n", "kube-system", "coredns")
  core = cm["data"]["Corefile"]
  a4, a6 = web["fqdn-web-a"]
  b4, _b6 = web["fqdn-web-b"]
  hosts = [f"{a4} www.example.test"]
  if a6:
    hosts.append(f"{a6} www.example.test")
  hosts += [f"{b4} api.svc.example.test", f"{b4} evil.example.test"]
  zone = ("example.test:53 {\n    hosts {\n"
          + "".join(f"        {h}\n" for h in hosts)
          + "        ttl 10\n    }\n}\n"
          "long.test:53 {\n    hosts {\n"
          f"        {a4} www.long.test\n        ttl 300\n    }}\n}}\n")
  cm["data"]["Corefile"] = core.rstrip("\n") + "\n" + zone
  for k in ("resourceVersion", "uid", "creationTimestamp",
            "managedFields"):
    cm["metadata"].pop(k, None)
  run.k("apply", "-f", "-", stdin=json.dumps(cm))
  run.k("rollout", "restart", "deployment", "-n", "kube-system", "coredns")
  run.k("rollout", "status", "deployment", "-n", "kube-system", "coredns",
        "--timeout=180s")


def ask(run, pod, name, rtype="A"):
  """`pod` asks the cluster's DNS for `name`: the addresses answered."""
  ok, out = dual.in_pod(run, pod, "busybox", "nslookup", f"-type={rtype}",
                        name + ".")
  found = re.findall(r"Address:\s*([0-9a-fA-F:.]+)", out or "")
  # The first `Address:` is the server's own.
  return found[1:] if ok else []


def reach(run, pod, addr, port=80):
  """Whether demo/<pod> opens a TCP connection to addr:port."""
  return base.connects(run, pod, dual.target(addr), port)


def compiles(run):
  """`policy: compiling` lines per node."""
  return {n: sum(1 for line in base.agent_lines(run, "policy: compiling")
                 if line.startswith(f"{n}: "))
          for n in base.reloads(run)}


def apply_and_wait(run, doc, what):
  """Apply `doc`; wait until every node has a changed set in force."""
  p0 = base.in_force(run)
  run.k("apply", "-f", "-", stdin=json.dumps(doc))
  base.wait(what, lambda: all(base.in_force(run)[n] >= p0[n] + 1
                              for n in p0), timeout=180)
  time.sleep(2)


def scenario(run, results, web):
  """F1-F10."""
  a4, a6 = web["fqdn-web-a"]
  b4, _ = web["fqdn-web-b"]
  crd = run.sh(run.kubectl, "get", "crd", "fqdnpolicies.f.einheit.dev",
               "-o", "name", check=False, quiet=True).strip()
  c0 = compiles(run)
  apply_and_wait(run, POLICY, "the FQDNPolicy in force")
  c1 = compiles(run)
  time.sleep(5)
  c1b = compiles(run)
  results["F1. the CRD is served; the first FQDNPolicy in force at one "
          "compile per node"] = (
    bool(crd) and all(c1[n] == c0[n] + 1 for n in c0) and c1b == c1,
    f"crd={crd!r} compiles before {c0}, after {c1}, 5 s later {c1b}")

  before4 = reach(run, "frontend-0", a4)
  before6 = reach(run, "frontend-0", a6) if a6 else False
  bystander = reach(run, "other-0", a4)
  results["F2. selected pods refused before asking DNS, both families; "
          "a pod not selected open"] = (
    not before4 and not before6 and bystander,
    f"frontend-0 -> web-a IPv4 {before4}, IPv6 {before6}; other-0 -> "
    f"web-a {bystander}")

  got4 = ask(run, "frontend-0", "www.example.test", "A")
  got6 = ask(run, "frontend-0", "www.example.test", "AAAA") if a6 else []
  results["F3. selected pods may still ask the cluster's DNS"] = (
    a4 in got4 and (not a6 or a6 in got6),
    f"A {got4}, AAAA {got6}")

  now4 = reach(run, "frontend-0", a4)
  now6 = reach(run, "frontend-0", a6) if a6 else True
  peer_before = reach(run, "frontend-1", a4)
  ask(run, "frontend-1", "www.example.test", "A")
  peer_after = reach(run, "frontend-1", a4)
  results["F4. after asking, a frontend pod reaches web-a over IPv4 and "
          "IPv6; the other node's frontend only once it asked"] = (
    now4 and now6 and not peer_before and peer_after,
    f"frontend-0 IPv4 {now4}, IPv6 {now6}; frontend-1 before asking "
    f"{peer_before}, after {peer_after}")

  other_port = reach(run, "frontend-0", a4, 8080)
  results["F5. the policy's port only"] = (
    not other_port, f"frontend-0 -> web-a:8080 {other_port}")

  evil = ask(run, "frontend-0", "evil.example.test", "A")
  evil_reach = reach(run, "frontend-0", b4)
  wild = ask(run, "frontend-0", "api.svc.example.test", "A")
  wild_reach = reach(run, "frontend-0", b4)
  results["F6. a name the policy does not list admits nothing; one its "
          "wildcard covers admits"] = (
    b4 in evil and not evil_reach and b4 in wild and wild_reach,
    f"evil.example.test {evil} -> {evil_reach}; api.svc.example.test "
    f"{wild} -> {wild_reach}")

  ask(run, "frontend-0", "www.example.test", "A")
  time.sleep(16)
  expired = reach(run, "frontend-0", a4)
  ask(run, "frontend-0", "www.example.test", "A")
  renewed = reach(run, "frontend-0", a4)
  results["F7. past the answer's TTL refused; asking again admits"] = (
    not expired and renewed,
    f"16 s after the answer {expired}; asked again {renewed}")

  long_ip = ask(run, "frontend-0", "www.long.test", "A")
  base.restart(run, "agent")
  time.sleep(3)
  after_agent = reach(run, "frontend-0", a4)
  # The restarted agent's own log: it compiled nothing.
  c3 = compiles(run)
  base.restart(run, "fd")
  time.sleep(3)
  after_fd = reach(run, "frontend-0", a4)
  results["F8. an answer learned before an agent restart and an fd "
          "restart still admits, with no compile"] = (
    a4 in long_ip and after_agent and after_fd
    and not any(c3.values()),
    f"www.long.test {long_ip}; after the agent restart {after_agent}, "
    f"after the fd restart {after_fd}; the restarted agents' compiles "
    f"{c3}")

  changed = json.loads(json.dumps(POLICY))
  changed["spec"]["egress"][0]["names"].append("more.example.test")
  apply_and_wait(run, changed, "the changed FQDNPolicy in force")
  c4 = compiles(run)
  still = reach(run, "frontend-0", a4)
  results["F9. a changed FQDNPolicy is in force with no compile"] = (
    c4 == c3 and still,
    f"compiles {c3} -> {c4}; frontend-0 -> web-a {still}")

  p0 = base.in_force(run)
  run.k("delete", "fqdnpolicy", "-n", "demo", "frontend-out")
  base.wait("the FQDNPolicy gone on every node", lambda: all(
    base.in_force(run)[n] >= p0[n] + 1 for n in p0), timeout=180)
  time.sleep(2)
  open_port = reach(run, "frontend-0", a4, 8080)
  open_b = reach(run, "frontend-1", b4)
  results["F10. the FQDNPolicy deleted: the frontend pods are open "
          "again"] = (
    open_port and open_b,
    f"frontend-0 -> web-a:8080 {open_port}; frontend-1 -> web-b {open_b}")


def main():
  """Create or reuse the cluster, deploy, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--name", default="f-fqdn")
  ap.add_argument("--image", default="docker.io/library/f:fqdn-dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:fqdn-dev")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd under DIR/<role>")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster and the web servers at the end")
  ap.add_argument("--docker", default="docker")
  ap.add_argument("--web-image", default="",
                  help="the web servers' image, run by docker on kind's "
                  "network (default the compiler image; an agnhost image "
                  "serves with netexec)")
  args = ap.parse_args()
  work = pathlib.Path(args.work)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  manifest = (REPO / "deploy" / "k8s" / "f-cni.yaml").read_text()
  manifest = re.sub(r"ghcr\.io/einheitdev/f:\S+", args.image, manifest)
  manifest = re.sub(r"ghcr\.io/einheitdev/f-compiler:\S+",
                    args.compiler_image, manifest)
  anchor = "  name: f-cni-config\n  namespace: kube-system\ndata:\n"
  assert anchor in manifest
  manifest = manifest.replace(anchor, anchor + '  fqdn-ttl-min: "5"\n')
  try:
    if not args.reuse:
      if args.node_storage:
        for role in ("control-plane", "worker"):
          (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                         exist_ok=True)
      (work / "kind.yaml").write_text(dual.kind_config(args.node_storage))
      run.sh(args.kind, "create", "cluster", "--name", args.name,
             "--config", work / "kind.yaml", "--kubeconfig",
             work / "kubeconfig")
      run.sh(args.kind, "load", "docker-image", "--name", args.name,
             args.image.split("/")[-1], args.compiler_image.split("/")[-1])
      run.k("apply", "-f", "-", stdin=manifest)
    nodes = sorted(n["metadata"]["name"] for n in
                   run.kj("get", "nodes")["items"])
    base.wait("every node Ready", lambda: all(
      any(c["type"] == "Ready" and c["status"] == "True"
          for c in n["status"]["conditions"])
      for n in run.kj("get", "nodes")["items"]), timeout=300)
    run.k("apply", "-f", "-", stdin=json.dumps(base.workloads(nodes)))
    base.wait("the demo pods", lambda: len(base.pods(run, "demo")) >= 6,
              timeout=300)
    web = web_servers(run, args.docker, args.web_image
                      or args.compiler_image.split("/")[-1])
    corefile(run, web)
    scenario(run, results, web)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      for name in WEB:
        subprocess.run([args.docker, "rm", "-f", name],
                       capture_output=True, check=False)
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  print()
  ok = len(results) == 10
  for name, (passed, detail) in results.items():
    print(f"{'PASS' if passed else 'FAIL'}  {name}: {detail}")
    ok &= passed
  return 0 if ok else 1


if __name__ == "__main__":
  sys.exit(main())
