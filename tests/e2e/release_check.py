#!/usr/bin/env python3
"""A release's checks on kind, a few clusters at a time.

Runs, against one pair of images (--image, --compiler-image, normally
the release candidate built with `ci/build.py image`), every job below,
`-j` at a time (default 2: four clusters at once on one workstation
made etcd time out, which failed specs that pass alone). Each job makes
its own cluster, named <prefix>-<job>, logs to <work>/<job>.log and
deletes its cluster at the end, whatever happened. A RESULT line is
printed as each job ends, and a summary at the end; exit status 0 only
when every job passed.

  conf-*     the upstream sig-network suites (kind_conformance.py) in the
             release's shapes; on `conf-ds` and `conf-wg` every agent
             also compares each incremental pass with a full
             translation (F_VERIFY_INCREMENTAL=1), and no comparison
             may differ; `conf-dsr` runs kind_dsr.py after the suites
  cni ...    each kind_*.py script; `ops-helm*` only with --helm
  l7-proxy*  kind_l7_proxy.py (`proxy to` in a cluster, beside kind_l7),
             natively and through the tunnel with WireGuard; only with
             --proxy-image, an image with Debian's haproxy
  upgrade*   kind_upgrade.py from --from (default: the latest release
             tag before VERSION), natively and with WireGuard
  firewall   kind_firewall.py
  lbpool     kind_lbpool.py: f's own LoadBalancer addresses, announced
             on kind's network, with failover timed
  ingress    kind_ingress.py: ingress-nginx and Envoy Gateway behind
             addresses of f's own, with the NetworkPolicies and
             FirewallPolicies of deploy/examples/ingress
  gateway*   kind_gateway.py: Gateway API TLSRoute passthrough served by
             f itself, natively and through the tunnel
  quickstart kind_quickstart.py: docs/quickstart-kind.md as written,
             with the images standing in for the release's

`--list` prints the jobs and their commands without running anything.
Name jobs to run only those. docs/releasing.md says where this sits in
a release.

The `incremental` subcommand is a step of the conf-* jobs: it reads
every node's f_agent_incremental_checks_total and fails if any
comparison differed.
"""

import argparse
import concurrent.futures
import dataclasses
import json
import pathlib
import re
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
REPO = HERE.parents[1]
# One quick spec: the cluster made and f deployed, for the full suites
# to run with --reuse after the agents are set up.
QUICK = "should provide secure master service"
VERIFY = "F_VERIFY_INCREMENTAL=1"

# name: (kind_conformance.py arguments, verify incremental, then dsr)
SHAPES = {
  "conf-ds": (["--dual-stack"], True, False),
  "conf-tun": (["--dual-stack", "--routing", "tunnel"], False, False),
  "conf-v6": (["--ipv6-only"], False, False),
  "conf-wg": (["--dual-stack", "--routing", "tunnel", "--encryption",
               "wireguard"], True, False),
  "conf-dsr": (["--dual-stack", "--set", "nodeport-mode=dsr"], False,
               True),
}

# name: (script, extra arguments)
SCRIPTS = {
  "cni": ("kind_cni.py", []),
  "dualstack": ("kind_dualstack.py", []),
  "encap": ("kind_encap.py", []),
  "flows": ("kind_flows.py", []),
  "fqdn": ("kind_fqdn.py", []),
  "l7": ("kind_l7.py", []),
  "l7-tun": ("kind_l7.py", ["--routing", "tunnel"]),
  "l7-wg": ("kind_l7.py", ["--encryption", "wireguard"]),
  "lb": ("kind_loadbalancer.py", []),
  "masq": ("kind_masq.py", []),
  "masq-ds": ("kind_masq.py", ["--dual-stack"]),
  "observe": ("kind_observe.py", []),
  "services": ("kind_services.py", []),
  "socklb": ("kind_socklb.py", []),
  "socklb-tun": ("kind_socklb.py", ["--routing", "tunnel"]),
  "ops": ("kind_ops.py", []),
  "ops-ds": ("kind_ops.py", ["--dual-stack"]),
  "ops-wg": ("kind_ops.py", ["--encryption", "wireguard"]),
  "firewall": ("kind_firewall.py", []),
  "lbpool": ("kind_lbpool.py", []),
  "ingress": ("kind_ingress.py", []),
  "gateway": ("kind_gateway.py", []),
  "gateway-tun": ("kind_gateway.py", ["--routing", "tunnel"]),
}

HELM_SCRIPTS = {
  "ops-helm": [],
  "ops-helm-ds": ["--dual-stack"],
  "ops-helm-kp": ["--kube-proxy"],
}

# kind_l7_proxy.py's shapes: name -> extra arguments. They need a proxy
# image (`--proxy-image`), and run only when given one.
PROXY_SCRIPTS = {
  "l7-proxy": [],
  "l7-proxy-tunwg": ["--routing", "tunnel", "--encryption", "wireguard"],
}

# The scripts that take `--set`, which a run's `--set`s are given to.
SETTABLE = frozenset({"kind_services.py", "kind_loadbalancer.py",
                      "kind_masq.py"})

def sets(args):
  """A run's `--set KEY=VALUE`s, as arguments."""
  out = []
  for item in getattr(args, "set", None) or ():
    out += ["--set", item]
  return out

@dataclasses.dataclass
class Job:
  """A cluster's worth of checks: steps run in order until one fails;
  `cleanup` always runs."""
  name: str
  steps: list
  cleanup: list

def version_key(version):
  """A sortable key for X.Y.Z."""
  return tuple(int(p) for p in version.split("."))

def previous_release(tags, version):
  """The latest vX.Y.Z tag before `version` (X.Y.Z or X.Y.Z-dev)."""
  base = version_key(version.split("-")[0])
  released = [t[1:] for t in tags if re.fullmatch(r"v\d+\.\d+\.\d+", t)]
  older = [v for v in released if version_key(v) < base]
  if not older:
    raise ValueError(f"no release tag before {version}")
  return max(older, key=version_key)

def common(args, script, name, work):
  """A kind_*.py script's command line with the run's tools and images."""
  return [sys.executable, str(HERE / script), "--kind", args.kind,
          "--kubectl", args.kubectl, "--name", name, "--work", str(work),
          "--image", args.image, "--compiler-image", args.compiler_image]

def conformance_job(args, job, work):
  """One conformance shape: made with a quick spec, the agents set up,
  the suites, the counters, the DSR script."""
  extra, verify, dsr = SHAPES[job]
  name = f"{args.prefix}-{job}"
  harness = common(args, "kind_conformance.py", name, work) + extra + sets(
      args)
  if args.cache:
    harness += ["--cache", args.cache]
  kubeconfig = str(work / "kubeconfig")
  kubectl = [args.kubectl, "--kubeconfig", kubeconfig, "-n", "kube-system"]
  steps = [harness + ["--focus", QUICK]]
  if verify:
    steps += [kubectl + ["set", "env", "ds/f", "-c", "agent", VERIFY],
              kubectl + ["rollout", "status", "ds/f", "--timeout=600s"]]
  steps.append(harness + ["--reuse"])
  if verify:
    steps.append([sys.executable, str(HERE / "release_check.py"),
                  "incremental", "--kubeconfig", kubeconfig, "--kubectl",
                  args.kubectl])
  if dsr:
    steps.append([sys.executable, str(HERE / "kind_dsr.py"), "--kubectl",
                  args.kubectl, "--kubeconfig", kubeconfig,
                  "--python-image", args.compiler_image])
  return Job(job, steps, [args.kind, "delete", "cluster", "--name", name])

def script_job(args, job, work):
  """One kind_*.py script, its cluster deleted by itself and again."""
  name = f"{args.prefix}-{job}"
  if job in HELM_SCRIPTS:
    argv = common(args, "kind_ops.py", name, work) + [
      "--helm", args.helm, *HELM_SCRIPTS[job]]
  elif job in PROXY_SCRIPTS:
    argv = common(args, "kind_l7_proxy.py", name, work) + [
      "--proxy-image", args.proxy_image, *PROXY_SCRIPTS[job]]
  elif job.startswith("upgrade"):
    argv = common(args, "kind_upgrade.py", name, work) + [
      "--from", args.from_version]
    if job == "upgrade-wg":
      argv += ["--routing", "tunnel", "--encryption", "wireguard"]
  elif job == "quickstart":
    argv = [sys.executable, str(HERE / "kind_quickstart.py"), "--kind",
            args.kind, "--kubectl", args.kubectl, "--name", name, "--work",
            str(work), "--image", args.image, "--compiler-image",
            args.compiler_image]
    if args.ref:
      argv += ["--ref", args.ref]
  else:
    script, extra = SCRIPTS[job]
    argv = common(args, script, name, work) + extra
    if script in SETTABLE:
      argv += sets(args)
  return Job(job, [argv + ["--delete"]],
             [args.kind, "delete", "cluster", "--name", name])

def job_names(helm, proxy_image=""):
  """Every job, in the order they start."""
  names = list(SHAPES) + list(SCRIPTS)
  if proxy_image:
    names += list(PROXY_SCRIPTS)
  if helm:
    names += list(HELM_SCRIPTS)
  return names + ["upgrade", "upgrade-wg", "quickstart"]

def jobs(args):
  """The jobs asked for, built."""
  known = job_names(args.helm, getattr(args, "proxy_image", ""))
  asked = args.jobs or known
  unknown = [j for j in asked if j not in known]
  if unknown:
    raise ValueError(f"unknown jobs {unknown} (with --helm: "
                     f"{list(HELM_SCRIPTS)}; with --proxy-image: "
                     f"{list(PROXY_SCRIPTS)}); known: {known}")
  out = []
  for job in asked:
    work = pathlib.Path(args.work) / job
    if job in SHAPES:
      out.append(conformance_job(args, job, work))
    else:
      out.append(script_job(args, job, work))
  return out

def run_job(job, work_root):
  """Run one job's steps into its log; (name, exit status, seconds)."""
  work = pathlib.Path(work_root) / job.name
  work.mkdir(parents=True, exist_ok=True)
  t = time.time()
  rc = 0
  with open(pathlib.Path(work_root) / f"{job.name}.log", "w") as log:
    for argv in job.steps:
      log.write("$ " + " ".join(map(str, argv)) + "\n")
      log.flush()
      rc = subprocess.run(list(map(str, argv)), stdout=log,
                          stderr=subprocess.STDOUT, check=False).returncode
      if rc:
        log.write(f"step failed: exit {rc}\n")
        break
    log.write("$ " + " ".join(job.cleanup) + "\n")
    log.flush()
    subprocess.run(job.cleanup, stdout=log, stderr=subprocess.STDOUT,
                   check=False)
  took = time.time() - t
  print(f"RESULT {job.name}: {'PASS' if rc == 0 else 'FAIL'} (exit {rc}) "
        f"in {took:.0f} s", flush=True)
  return job.name, rc, took

def summary(results):
  """The end-of-run lines."""
  passed = [n for n, rc, _ in results if rc == 0]
  failed = [n for n, rc, _ in results if rc != 0]
  lines = [f"{len(passed)} of {len(results)} jobs passed"]
  if failed:
    lines.append("FAILED: " + ", ".join(failed))
  return lines

def incremental_differs(metrics):
  """From agents' /metrics texts: (comparisons, differing ones)."""
  checks = differs = 0
  for text in metrics:
    for line in text.splitlines():
      m = re.match(r'f_agent_incremental_checks_total\{([^}]*)\}\s+(\S+)',
                   line)
      if not m:
        continue
      n = int(float(m.group(2)))
      checks += n
      if 'result="differs"' in m.group(1):
        differs += n
  return checks, differs

def agent_metrics(kubeconfig, kubectl, docker="docker"):
  """Every node's agent /metrics text, read inside the node container
  (the agents listen on the node's address, port 9890)."""
  nodes = json.loads(subprocess.run(
    [kubectl, "--kubeconfig", str(kubeconfig), "get", "nodes", "-o",
     "json"], capture_output=True, text=True, check=True).stdout)["items"]
  texts = []
  for n in nodes:
    ip = next(a["address"] for a in n["status"]["addresses"]
              if a["type"] == "InternalIP")
    host = f"[{ip}]" if ":" in ip else ip
    texts.append(subprocess.run(
      [docker, "exec", n["metadata"]["name"], "curl", "-s", "-m", "10",
       f"http://{host}:9890/metrics"], capture_output=True, text=True,
      check=False).stdout)
  return texts

def incremental(argv):
  """The `incremental` subcommand: exit 1 if any comparison differed or
  none was made."""
  ap = argparse.ArgumentParser(prog="release_check.py incremental")
  ap.add_argument("--kubeconfig", required=True)
  ap.add_argument("--kubectl", required=True)
  args = ap.parse_args(argv)
  texts = agent_metrics(args.kubeconfig, args.kubectl)
  checks, differs = incremental_differs(texts)
  print(f"{checks} incremental passes compared with a full translation "
        f"on {len(texts)} nodes, {differs} differed")
  return 0 if checks and not differs else 1

def main(argv=None):
  """Build the jobs; list them or run them."""
  argv = sys.argv[1:] if argv is None else argv
  if argv[:1] == ["incremental"]:
    return incremental(argv[1:])
  ap = argparse.ArgumentParser(
    description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--helm", default="",
                  help="helm, for the ops-helm* jobs (else left out)")
  ap.add_argument("--proxy-image", default="",
                  help="an image with Debian's haproxy, in docker, for "
                  "the l7-proxy* jobs (else left out)")
  ap.add_argument("--image", default="docker.io/library/f:dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--from", dest="from_version", default="",
                  metavar="VERSION",
                  help="the release the upgrade jobs start from "
                  "(default: the latest release tag before VERSION)")
  ap.add_argument("--ref", default="",
                  help="the quickstart job's --ref (default: this tree, "
                  "which must be a release commit)")
  ap.add_argument("--cache", default="",
                  help="the conformance jobs' test binaries cache")
  ap.add_argument("--prefix", default="f-rel",
                  help="cluster names are <prefix>-<job>")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-release-check"))
  ap.add_argument("--set", action="append", metavar="KEY=VALUE",
                  help="an f-cni-config setting for every conformance "
                  "job and every script that takes one (kind_services, "
                  "kind_loadbalancer, kind_masq), e.g. --set "
                  "nodeport-acceleration=xdp")
  ap.add_argument("-j", "--parallel", type=int, default=2,
                  help="clusters at once")
  ap.add_argument("--list", action="store_true",
                  help="print the jobs' commands and stop")
  ap.add_argument("jobs", nargs="*", help="only these jobs")
  args = ap.parse_args(argv)
  args.kind = str(pathlib.Path(args.kind).resolve())
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  if not args.from_version:
    tags = subprocess.run(["git", "-C", str(REPO), "tag"],
                          capture_output=True, text=True,
                          check=True).stdout.split()
    version = (REPO / "VERSION").read_text().strip()
    args.from_version = previous_release(tags, version)
  try:
    todo = jobs(args)
  except ValueError as exc:
    ap.error(str(exc))
  if args.list:
    for job in todo:
      print(f"{job.name}:")
      for step in job.steps:
        print("  $ " + " ".join(map(str, step)))
    return 0
  pathlib.Path(args.work).mkdir(parents=True, exist_ok=True)
  print(f"{len(todo)} jobs, {args.parallel} at a time; logs in "
        f"{args.work}", flush=True)
  with concurrent.futures.ThreadPoolExecutor(args.parallel) as pool:
    results = list(pool.map(lambda j: run_job(j, args.work), todo))
  for line in summary(results):
    print(line)
  return 0 if all(rc == 0 for _, rc, _ in results) else 1

if __name__ == "__main__":
  sys.exit(main())
