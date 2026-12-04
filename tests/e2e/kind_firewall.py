#!/usr/bin/env python3
"""FirewallPolicies that read conntrack: the 0.12.0 regressions, on kind.

A FirewallPolicy that allows established flows first must neither open
a pod to what its NetworkPolicy refuses nor let a client on its own
node through unjudged. Both held in 0.11.0 and are fixed in 0.12.0
(docs/RELEASE_v0.12.0.md, "Security fix"). Creates a two-node kind
cluster with no CNI and no kube-proxy, deploys f (this tree's manifest
and --image/--compiler-image, or with `--release VERSION` that tag's
manifest and its released images) and checks, printing a transcript:

  1. with no FirewallPolicy, from a container on kind's network that is
     no node: a pod under a deny-all ingress NetworkPolicy is refused
     through either node's NodePort, a pod with no policy answers, and
     the worker's port 23 is refused (nothing listens);
  2. `node-guard`, a host FirewallPolicy whose `@tc_ingress(uplink)`
     begins `allow if conntrack(pkt).state in [established, related]`
     and drops port 23, is in force on every node;
  3. with it: the deny-all pod is still refused through both NodePorts
     (0.11.0 answered every time: the bypass), the other still answers,
     and port 23 is dropped (no answer at all);
  4. `node-guard` removed, the documented `ssh-guard` (read from
     docs/kubernetes.md) is in force on every node: it bans a source
     after its fourth SSH connection in a second;
  5. a client on the SSH pod's own node opening eight connections in a
     row is banned after at most four (0.11.0 let all of them through);
  6. a client on the other node likewise;
  7. a fresh client still reaches the SSH pod: the ban is per source.

Never touches the machine's own network: everything runs inside kind's
node containers and on kind's docker network. `--delete` removes the
cluster at the end. Exit status 0 only when every check passed.
"""

import argparse
import json
import pathlib
import re
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_upgrade as up  # noqa: E402

REPO = base.REPO
NS = "fw"
SHOP = "shop"
DOC = REPO / "docs" / "kubernetes.md"
CHECKS = 7

GUARD = """\
apiVersion: f.einheit.dev/v1alpha1
kind: FirewallPolicy
metadata:
  name: node-guard
spec:
  policy: |
    endpoints uplink

    @tc_ingress(uplink)
    allow if conntrack(pkt).state in [established, related]
    drop if pkt.proto == tcp and pkt.dst_port == 23
  tests:
    - name: telnet is dropped
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp(src_ip="203.0.113.7", dst_ip="10.0.0.2", dst_port=23, syn=true)
      expected: {bpf_action: drop}
    - name: http passes
      hook: tc_ingress
      test_packet:
        builder: >-
          tcp(src_ip="203.0.113.7", dst_ip="10.0.0.2", dst_port=80, syn=true)
      expected: {bpf_action: allow}
"""

HTTP = ("import http.server as h; "
        "h.test(h.SimpleHTTPRequestHandler, port=8080)")

# A stand-in sshd: a banner on port 22 to every connection.
SSHD = r"""
import socket
s = socket.create_server(("0.0.0.0", 22), backlog=64)
while True:
  c, _ = s.accept()
  try:
    c.sendall(b"SSH-2.0-stand-in\r\n")
  except OSError:
    pass
  c.close()
"""

SLEEP = "import time; time.sleep(1e9)"

# argv: LABEL,HOST,PORT ...; prints "LABEL VERDICT ERROR" per target.
PROBE = r"""
import socket, sys
for spec in sys.argv[1:]:
  label, host, port = spec.split(",")
  try:
    c = socket.create_connection((host, int(port)), timeout=3)
    c.settimeout(3)
    c.sendall(b"GET / HTTP/1.0\r\n\r\n")
    print(label, "answered" if c.recv(15) else "closed", "-")
  except OSError as e:
    print(label, "refused", type(e).__name__)
"""

# argv: HOST N; N SSH connections in a row, "I ok|refused" each.
BURST = r"""
import socket, sys
host, n = sys.argv[1], int(sys.argv[2])
for i in range(n):
  try:
    c = socket.create_connection((host, 22), timeout=1.5)
    c.settimeout(1.5)
    ok = c.recv(16).startswith(b"SSH-")
    c.close()
    print(i + 1, "ok" if ok else "refused")
  except OSError as e:
    print(i + 1, "refused", type(e).__name__)
"""

def doc_policy(text, name):
  """The ```yaml block of a page that defines the object `name`."""
  for m in re.finditer(r"^```yaml\n(.*?)^```$", text, re.S | re.M):
    if re.search(rf"^  name: {re.escape(name)}$", m.group(1), re.M):
      return m.group(1)
  raise ValueError(f"no ```yaml block defines {name}")

def parse_probes(text):
  """PROBE's output: {label: (verdict, error class)}."""
  out = {}
  for line in text.splitlines():
    words = line.split()
    if len(words) == 3:
      out[words[0]] = (words[1], words[2])
  return out

def parse_burst(text):
  """BURST's output: [True for each connection that got the banner]."""
  out = []
  for line in text.splitlines():
    words = line.split()
    if len(words) >= 2 and words[0].isdigit():
      out.append(words[1] == "ok")
  return out

def banned(burst, budget=4):
  """Whether a burst of connections was cut off: at most `budget` got
  through, at least one did, and none after the first refusal."""
  if not burst or not burst[0]:
    return False
  first = burst.index(False) if False in burst else len(burst)
  return first <= budget and not any(burst[first:])

def outcome(tries, label):
  """`label`'s verdicts over several probe rounds: the set of (verdict,
  error class) seen."""
  return sorted({t[label] for t in tries if label in t})

def probe(run, args, specs, rounds=3):
  """Each target from a container on kind's network, `rounds` times."""
  tries = []
  for _ in range(rounds):
    tries.append(parse_probes(run.sh(
      "docker", "run", "--rm", "--network", "kind", args.python_image,
      "python3", "-c", PROBE, *specs, quiet=True)))
  print(json.dumps({s.split(",")[0]: outcome(tries, s.split(",")[0])
                    for s in specs}), flush=True)
  return tries

def all_refused(tries, labels):
  """Every round refused every one of `labels`."""
  return all(t.get(lb, ("missing",))[0] == "refused"
             for t in tries for lb in labels)

def all_answered(tries, labels):
  """Every round was answered by every one of `labels`."""
  return all(t.get(lb, ("missing",))[0] == "answered"
             for t in tries for lb in labels)

def enforced(run):
  """{node: the FirewallPolicies its agent has in force}."""
  out = {}
  for p in run.kj("-n", "kube-system", "get", "pods", "-l",
                  "app.kubernetes.io/name=f")["items"]:
    text = run.k("-n", "kube-system", "exec", p["metadata"]["name"], "-c",
                 "agent", "--", "f-agent", "status", "--json", check=False,
                 quiet=True)
    try:
      doc = json.loads(text)
    except ValueError:
      doc = {}
    out[p["spec"]["nodeName"]] = sorted(
      (doc.get("firewall") or {}).get("enforced") or ())
  return out

def wait_enforced(run, name, present=True, timeout=180):
  """Until every node has (or no longer has) `name` in force."""
  def done():
    state = enforced(run)
    return state if state and all(
      (name in v) == present for v in state.values()) else None
  state = base.wait(f"{name} {'in force' if present else 'gone'} on "
                    "every node", done, timeout=timeout, every=3)
  # Enforced is the agent's word; the datapath follows within a moment.
  time.sleep(3)
  return state

def services(args):
  """`locked` (deny-all ingress) and `open`, each behind a NodePort, on
  the worker."""
  wk = up.node(args, "worker")
  docs = [{"apiVersion": "v1", "kind": "Namespace",
           "metadata": {"name": NS}}]
  for name in ("locked", "open"):
    docs.append(up.pod(name, wk, args.python_image, HTTP, [],
                       {"app": name}, ns=NS))
    docs.append({"apiVersion": "v1", "kind": "Service",
                 "metadata": {"name": name, "namespace": NS},
                 "spec": {"type": "NodePort",
                          "externalTrafficPolicy": "Cluster",
                          "selector": {"app": name},
                          "ports": [{"port": 80, "targetPort": 8080}]}})
  docs.append({"apiVersion": "networking.k8s.io/v1",
               "kind": "NetworkPolicy",
               "metadata": {"name": "locked-deny", "namespace": NS},
               "spec": {"podSelector": {"matchLabels": {"app": "locked"}},
                        "policyTypes": ["Ingress"]}})
  return docs

def bypass(run, args, results):
  """Checks 1-3."""
  up.apply(run, *services(args))
  run.k("-n", NS, "wait", "--for=condition=Ready", "pod/locked",
        "pod/open", "--timeout=300s")
  cp4 = up.addresses(run, up.node(args, "control-plane"))[4]
  wk4 = up.addresses(run, up.node(args, "worker"))[4]
  port = {n: run.kj("-n", NS, "get", "svc", n)["spec"]["ports"][0][
    "nodePort"] for n in ("locked", "open")}
  specs = [f"locked-via-cp,{cp4},{port['locked']}",
           f"locked-via-worker,{wk4},{port['locked']}",
           f"open-via-cp,{cp4},{port['open']}",
           f"open-via-worker,{wk4},{port['open']}",
           f"telnet-worker,{wk4},23"]
  locked = ["locked-via-cp", "locked-via-worker"]
  opened = ["open-via-cp", "open-via-worker"]
  # The policy in force before the first probe.
  time.sleep(5)
  print("\nno FirewallPolicy:", flush=True)
  before = probe(run, args, specs)
  results["1. no FirewallPolicy: the deny-all pod refused, the other "
          "answers, port 23 refused"] = (
    all_refused(before, locked) and all_answered(before, opened)
    and outcome(before, "telnet-worker") == [
      ("refused", "ConnectionRefusedError")],
    json.dumps({lb: outcome(before, lb) for lb in locked + opened
                + ["telnet-worker"]}))
  run.k("apply", "-f", "-", stdin=GUARD)
  state = wait_enforced(run, "node-guard")
  results["2. node-guard (uplink, reads conntrack) in force on every "
          "node"] = (True, json.dumps(state))
  print("\nwith node-guard:", flush=True)
  after = probe(run, args, specs)
  results["3. node-guard does not open the deny-all pod; port 23 "
          "dropped"] = (
    all_refused(after, locked) and all_answered(after, opened)
    and outcome(after, "telnet-worker") == [("refused", "TimeoutError")],
    json.dumps({lb: outcome(after, lb) for lb in locked + opened
                + ["telnet-worker"]}))
  run.k("delete", "firewallpolicy", "node-guard")
  wait_enforced(run, "node-guard", present=False)

def burst(run, client, host, n=8):
  """N SSH connections in a row from pod shop/<client>."""
  out = run.k("-n", SHOP, "exec", client, "--", "python3", "-c", BURST,
              host, str(n), check=False, quiet=True)
  got = parse_burst(out)
  print(f"{client}: {' '.join('ok' if g else 'refused' for g in got)}",
        flush=True)
  return got

def ssh_guard(run, args, results):
  """Checks 4-7."""
  cp, wk = up.node(args, "control-plane"), up.node(args, "worker")
  py = args.python_image
  up.apply(run, {"apiVersion": "v1", "kind": "Namespace",
                 "metadata": {"name": SHOP}},
           up.pod("sshd", wk, py, SSHD, [], {"app": "sshd"}, ns=SHOP),
           up.pod("near", wk, py, SLEEP, [], {"role": "client"}, ns=SHOP),
           up.pod("far", cp, py, SLEEP, [], {"role": "client"}, ns=SHOP),
           up.pod("fresh", wk, py, SLEEP, [], {"role": "client"},
                  ns=SHOP))
  run.k("-n", SHOP, "wait", "--for=condition=Ready", "pod/sshd",
        "pod/near", "pod/far", "pod/fresh", "--timeout=300s")
  sshd = run.kj("-n", SHOP, "get", "pod", "sshd")["status"]["podIP"]
  run.k("apply", "-f", "-", stdin=doc_policy(DOC.read_text(), "ssh-guard"))
  state = wait_enforced(run, "ssh-guard")
  results["4. ssh-guard, as docs/kubernetes.md has it, in force on every "
          "node"] = (True, json.dumps(state))
  print("\nwith ssh-guard, eight SSH connections in a row:", flush=True)
  near = burst(run, "near", sshd)
  results["5. ssh-guard bans a client on the SSH pod's own node after "
          "at most four connections"] = (
    banned(near), f"{sum(near)} of {len(near)} through")
  far = burst(run, "far", sshd)
  results["6. ssh-guard bans a client on the other node after at most "
          "four connections"] = (
    banned(far), f"{sum(far)} of {len(far)} through")
  fresh = burst(run, "fresh", sshd, n=1)
  results["7. a fresh client still reaches the SSH pod"] = (
    fresh == [True], f"{sum(fresh)} of {len(fresh)} through")

def main():
  """Create, deploy, check, report."""
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--name", default="f-firewall")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-firewall"))
  ap.add_argument("--image", default="docker.io/library/f:dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--release", default="", metavar="VERSION",
                  help="check a released version instead: its tag's "
                  "manifest and its ghcr.io images (0.11.0 fails 3 and 5)")
  ap.add_argument("--python-image", default="python:3.13-alpine",
                  help="the test pods' and the outside client's image")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  args = ap.parse_args()
  args.encryption = "none"
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  if args.release:
    args.image, args.compiler_image = up.release_images(args.release)
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    up.create(run, args, work, dual_stack=False)
    refs = up.local_names(args.image, args.compiler_image)
    if refs:
      run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
    up.install(run, args, up.manifest_at(
      f"v{args.release}" if args.release else ""), args.image,
      args.compiler_image)
    print(f"f: {up.f_images(run)}", flush=True)
    bypass(run, args, results)
    ssh_guard(run, args, results)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  return up.report_results(results, CHECKS)

if __name__ == "__main__":
  sys.exit(main())
