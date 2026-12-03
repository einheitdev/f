#!/usr/bin/env python3
"""Service programming latency, measured from inside a pod.

cni_bench.py copies this into its client pod (a ConfigMap) and runs it
there, so that the moment a Service is created and the moment the first
connection through it succeeds are read from the same clock. Standard
library only; it talks to the API server with the pod's ServiceAccount.

  batch: creates `--count` Services selecting `--selector`, from
    `--threads` threads, then times until the last one created, and a
    sample of the others, answers through its ClusterIP.
  probe: `--reps` times, creates one Service selecting `probe=a` and
    times until its ClusterIP answers with backend a's hostname; then
    changes the selector to `probe=b` and times until b answers; then
    deletes it.
  collide: connects to `--vip` (a ClusterIP whose one backend is
    `--backend`) from a source port, closes, then connects to `--backend`
    directly from the same port; and, as a control, directly twice from
    other ports. Any CNI should complete all four.
  policy: `--reps` times, creates a NetworkPolicy isolating the pods
    labelled `probe=a` for ingress, admitting a label no pod has, and
    times until `--backend` (probe-a's address) stops answering on
    `--port`; then deletes it and times until it answers again
    (kwok_scale.py).

Prints one JSON object on stdout.
"""

import argparse
import concurrent.futures
import json
import os
import random
import socket
import ssl
import sys
import time
import urllib.error
import urllib.request

SA = "/var/run/secrets/kubernetes.io/serviceaccount"

class Api:
  """A minimal client for the Services of one namespace."""

  def __init__(self, namespace, group="api/v1"):
    host = os.environ["KUBERNETES_SERVICE_HOST"]
    port = os.environ["KUBERNETES_SERVICE_PORT"]
    if ":" in host:
      host = f"[{host}]"
    self.base = f"https://{host}:{port}/{group}/namespaces/{namespace}"
    with open(f"{SA}/token", encoding="utf-8") as f:
      self.token = f.read().strip()
    self.ctx = ssl.create_default_context(cafile=f"{SA}/ca.crt")

  def call(self, method, path, body=None, ctype="application/json"):
    """Sends one request and returns the decoded JSON answer.

    Args:
      method: HTTP method.
      path: Path below the namespace, e.g. "/services".
      body: Object to send as JSON, or None.
      ctype: Content-Type of the body.

    Returns:
      The answer, decoded.
    """
    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(self.base + path, data=data, method=method)
    req.add_header("Authorization", f"Bearer {self.token}")
    req.add_header("Content-Type", ctype)
    for attempt in range(8):
      try:
        with urllib.request.urlopen(req, context=self.ctx, timeout=30) as r:
          return json.loads(r.read() or b"{}")
      except urllib.error.HTTPError as e:
        # 429 and 5xx are the API server shedding load: back off, retry.
        if e.code in (429, 500, 502, 503, 504) and attempt < 7:
          time.sleep(0.2 * (attempt + 1))
          continue
        raise

def service(name, selector, port=80, target=9376):
  """Returns a ClusterIP Service object.

  Args:
    name: Service name.
    selector: Label selector, a dict.
    port: The Service's port.
    target: The backends' port.

  Returns:
    The Service, as a dict.
  """
  return {
      "apiVersion": "v1", "kind": "Service",
      "metadata": {"name": name, "labels": {"cni-bench": "scale"}},
      "spec": {"selector": selector,
               "ports": [{"port": port, "targetPort": target,
                          "protocol": "TCP"}]},
  }

def hello(ip, port, timeout=0.25):
  """Connects once and returns what the server wrote, or None.

  Args:
    ip: Address to connect to.
    port: Port.
    timeout: Connect and read timeout, seconds.

  Returns:
    The decoded answer, stripped, or None on any failure.
  """
  try:
    with socket.create_connection((ip, port), timeout=timeout) as s:
      s.settimeout(timeout)
      chunks = []
      while True:
        b = s.recv(256)
        if not b:
          break
        chunks.append(b)
      return b"".join(chunks).decode(errors="replace").strip() or None
  except OSError:
    return None

def wait_for(ip, port, want, deadline, clock=time.monotonic):
  """Polls until a connection answers `want` (any answer if None).

  Args:
    ip: Address.
    port: Port.
    want: Expected answer, or None for any non-empty answer.
    deadline: Clock value to give up at.
    clock: The clock.

  Returns:
    The clock value at the first matching answer, or None at deadline.
  """
  while clock() < deadline:
    got = hello(ip, port)
    if got is not None and (want is None or got == want):
      return clock()
    time.sleep(0.02)
  return None

def batch(api, args):
  """Creates many Services and times until they answer.

  Args:
    api: An Api.
    args: Parsed arguments.

  Returns:
    The result, a dict.
  """
  key, _, value = args.selector.partition("=")
  names = [f"{args.prefix}-{i}" for i in range(args.start,
                                               args.start + args.count)]
  t0 = time.monotonic()
  done = []

  def create(name):
    r = api.call("POST", "/services", service(name, {key: value}))
    done.append((time.monotonic(), r["spec"]["clusterIP"]))

  with concurrent.futures.ThreadPoolExecutor(args.threads) as pool:
    list(pool.map(create, names))
  t_api = time.monotonic()
  done.sort()
  last_ip = done[-1][1]
  deadline = t_api + args.timeout
  t_last = wait_for(last_ip, 80, None, deadline)
  sample = random.Random(1).sample([ip for _, ip in done],
                                   min(args.sample, len(done)))
  t_sample = None
  missing = 0
  for ip in sample:
    t = wait_for(ip, 80, None, deadline)
    if t is None:
      missing += 1
    else:
      t_sample = max(t_sample or t, t)
  return {
      "count": args.count, "api_s": t_api - t0,
      "last_reachable_s": None if t_last is None else t_last - t0,
      "last_after_create_s": None if t_last is None else t_last - done[-1][0],
      "sample": len(sample), "sample_unreachable": missing,
      "sample_all_reachable_s": (None if missing or t_sample is None
                                 else t_sample - t0),
      "timeout_s": args.timeout,
  }

def connect_from(ip, port, sport, timeout=3.0):
  """Opens and closes one TCP connection from a given source port.

  Args:
    ip: Destination address.
    port: Destination port.
    sport: Source port to bind.
    timeout: Connect timeout, seconds.

  Returns:
    {"ok": bool, "ms": time taken, "error": text or None}.
  """
  s = socket.socket()
  s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
  s.bind(("0.0.0.0", sport))
  s.settimeout(timeout)
  t = time.monotonic()
  try:
    s.connect((ip, port))
    return {"ok": True, "ms": (time.monotonic() - t) * 1000, "error": None}
  except OSError as e:
    return {"ok": False, "ms": (time.monotonic() - t) * 1000,
            "error": repr(e)}
  finally:
    s.close()

def collide(args, connect=connect_from, sleep=time.sleep):
  """A direct connection on the 4-tuple a ClusterIP one just used.

  Args:
    args: Parsed arguments (vip, backend, port, sport, wait).
    connect: connect_from, or a stand-in.
    sleep: time.sleep, or a stand-in.

  Returns:
    Each step's outcome, and `direct_after_vip_ok`, the one that matters.
  """
  out = {"control_1": connect(args.backend, args.port, args.sport + 1)}
  sleep(args.wait)
  out["control_2"] = connect(args.backend, args.port, args.sport + 2)
  out["via_vip"] = connect(args.vip, args.port, args.sport)
  sleep(args.wait)
  out["direct_same_sport"] = connect(args.backend, args.port, args.sport)
  out["direct_after_vip_ok"] = out["direct_same_sport"]["ok"]
  out["wait_s"] = args.wait
  return out

def probe(api, args):
  """Times create-to-connect and a backend change, `reps` times.

  Args:
    api: An Api.
    args: Parsed arguments.

  Returns:
    The result, a dict with one entry per repetition.
  """
  reps = []
  misses = 0
  for k in range(args.reps):
    name = f"probe-{args.tag}-{k}"
    t0 = time.monotonic()
    r = api.call("POST", "/services", service(name, {"probe": "a"}))
    ip = r["spec"]["clusterIP"]
    t1 = wait_for(ip, 80, "probe-a", t0 + args.timeout)
    rep = {"ip": ip, "create_to_connect_s": None if t1 is None else t1 - t0}
    if t1 is not None:
      t2 = time.monotonic()
      api.call("PATCH", f"/services/{name}",
               {"spec": {"selector": {"probe": "b"}}},
               ctype="application/merge-patch+json")
      t3 = wait_for(ip, 80, "probe-b", t2 + args.timeout)
      rep["backend_change_s"] = None if t3 is None else t3 - t2
    api.call("DELETE", f"/services/{name}")
    reps.append(rep)
    misses = misses + 1 if t1 is None else 0
    # Two misses in a row: the datapath is not taking new Services.
    if misses >= 2:
      break
    time.sleep(1)
  return {"reps": reps, "timeout_s": args.timeout}

def isolating_policy(name, selector):
  """Returns a NetworkPolicy isolating `selector` for ingress.

  Args:
    name: Policy name.
    selector: The pods it selects, a dict of labels.

  Returns:
    The NetworkPolicy, as a dict: it admits only a label no pod has.
  """
  return {
      "apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
      "metadata": {"name": name, "labels": {"cni-bench": "scale"}},
      "spec": {"podSelector": {"matchLabels": selector},
               "policyTypes": ["Ingress"],
               "ingress": [{"from": [{"podSelector": {
                   "matchLabels": {"cni-bench-nobody": "x"}}}]}]},
  }

def wait_gone(ip, port, deadline, clock=time.monotonic, probe=hello,
              runs=3, timeout=0.25):
  """Polls until connections time out `runs` times in a row.

  A NetworkPolicy drops: a refused connect times out. One that fails
  at once (a reset, a refusal) is something else, and one timeout on
  its own can be a loaded node: neither counts.

  Args:
    ip: Address.
    port: Port.
    deadline: Clock value to give up at.
    clock: The clock.
    probe: hello, or a stand-in.
    runs: Timeouts in a row that count as refused.
    timeout: hello's timeout; a failure sooner than most of it is not
      a timeout.

  Returns:
    The clock value at the first of those timeouts, or None at deadline.
  """
  first, seen = None, 0
  while clock() < deadline:
    t = clock()
    got = probe(ip, port)
    if got is None and clock() - t >= 0.8 * timeout:
      first = t if seen == 0 else first
      seen += 1
      if seen >= runs:
        return first
    else:
      seen = 0
    time.sleep(0.02)
  return None

def policy(api, args):
  """Times a NetworkPolicy into force and out of it, `reps` times.

  Args:
    api: An Api on the networking.k8s.io group.
    args: Parsed arguments (backend, port, reps, tag, timeout).

  Returns:
    The result, a dict with one entry per repetition.
  """
  reps = []
  for k in range(args.reps):
    name = f"probe-{args.tag}-{k}"
    t0 = time.monotonic()
    api.call("POST", "/networkpolicies",
             isolating_policy(name, {"probe": "a"}))
    t1 = wait_gone(args.backend, args.port, t0 + args.timeout)
    t2 = time.monotonic()
    api.call("DELETE", f"/networkpolicies/{name}")
    t3 = wait_for(args.backend, args.port, None, t2 + args.timeout)
    reps.append({"apply_s": None if t1 is None else t1 - t0,
                 "remove_s": None if t3 is None else t3 - t2})
    time.sleep(1)
  return {"reps": reps, "timeout_s": args.timeout}

def main(argv=None):
  """Parses arguments, runs one mode, prints JSON."""
  p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  p.add_argument("mode",
                 choices=["batch", "probe", "collide", "policy"])
  p.add_argument("--namespace", default="cni-bench")
  p.add_argument("--prefix", default="scale")
  p.add_argument("--start", type=int, default=0)
  p.add_argument("--count", type=int, default=1000)
  p.add_argument("--selector", default="app=scale")
  p.add_argument("--threads", type=int, default=16)
  p.add_argument("--sample", type=int, default=20)
  p.add_argument("--reps", type=int, default=5)
  p.add_argument("--tag", default="x")
  p.add_argument("--timeout", type=float, default=60.0)
  p.add_argument("--vip")
  p.add_argument("--backend")
  p.add_argument("--port", type=int, default=12865)
  p.add_argument("--sport", type=int, default=41000)
  p.add_argument("--wait", type=float, default=1.0)
  args = p.parse_args(argv)
  if args.mode == "collide":
    out = collide(args)
  elif args.mode == "policy":
    out = policy(Api(args.namespace, "apis/networking.k8s.io/v1"), args)
  else:
    api = Api(args.namespace)
    out = batch(api, args) if args.mode == "batch" else probe(api, args)
  json.dump(out, sys.stdout)
  print()

if __name__ == "__main__":
  main()
