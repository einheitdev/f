"""The upstream sig-network conformance suites, against any cluster.

The NetworkPolicy and Services suites of the cluster's own Kubernetes
release (and with a dual-stack cluster, the DualStack suite), run with
ginkgo from the release's `kubernetes-test-linux-amd64.tar.gz`, minus
an explicit list of what f declares unsupported (`SKIPS`, each entry
with its reason). docs/conformance.md is the long form and has the
results.

Two callers: `kubectl f connectivity test --conformance`, against the
user's cluster, and tests/e2e/kind_conformance.py, which makes a kind
cluster first. Both run the same `run_suites`, so the evidence a user
gets is the evidence we publish.
"""

import json
import pathlib
import re
import subprocess
import sys
import tarfile
import urllib.request
import xml.etree.ElementTree as ET

DL = "https://dl.k8s.io/{version}/kubernetes-test-linux-amd64.tar.gz"

# Which specs are in scope, by suite. A spec's full text starts with its
# SIG; the NetworkPolicy API spec is a describe of its own.
SUITES = {
  "NetworkPolicy": r"\[sig-network\] (Netpol|NetworkPolicy)",
  "Services": r"\[sig-network\] Services ",
}

# On a dual-stack cluster, the dual-stack specs too: f serves IPv6
# ClusterIPs and NodePorts.
SUITES_DUAL = {
  **SUITES,
  "DualStack": r"\[sig-network\] \[Feature:IPv6DualStack\]",
}

# What is not run, and why. Each entry is (regex over the spec's full
# text, reason). The first match names the reason in the report.
SKIPS = (
  # A single-stack cluster has no IPv6 to test; `--dual-stack` runs
  # these (SKIPS_DUAL drops this entry).
  (r"IPv6|[Dd]ual[- ]?[Ss]tack|\[Feature:IPv6DualStack\]",
   "IPv6 / dual stack: a single-stack cluster has no IPv6"),
  # fwl has no SCTP match; SCTP policy ports allow nothing and SCTP
  # Services are not translated (docs/kubernetes.md "What is not
  # enforced").
  (r"SCTP", "SCTP: not supported"),
  # LoadBalancer Services and externalIPs are f's (docs/kubernetes.md
  # § Services) and run. The specs that need a cloud's load balancer
  # are `[sig-network] LoadBalancers ... [Feature:LoadBalancer]`,
  # outside both suites, and skipped below as an optional feature.
  # The suite's own categories that do not belong in a shared run.
  (r"\[Serial\]", "[Serial]: needs the whole cluster to itself"),
  (r"\[Disruptive\]", "[Disruptive]: restarts or breaks nodes"),
  (r"\[Flaky\]", "[Flaky]: upstream marks it unreliable"),
  # Optional features, outside conformance -- except NetworkPolicy
  # itself: every Netpol spec is tagged [Feature:NetworkPolicy], and it
  # is what f is for, so it runs. The pattern must be RE2 (ginkgo's), so
  # no lookahead: it skips every feature whose name does not start with
  # N. In scope that is [Feature:SCTPConnectivity], already skipped above.
  (r"\[Feature:[^N\]][^\]]*\]",
   "[Feature:...]: optional, not conformance"),
)
# On a dual-stack cluster: the same list without the IPv6 entry, and with
# [Feature:IPv6DualStack] let through as [Feature:NetworkPolicy] is. RE2
# has no lookahead, so the feature pattern spells "not N, and not I, IP,
# IPv": every feature name but those starting with N or IPv.
SKIPS_DUAL = tuple(
  (r"\[Feature:(?:[^IN\]]|I[^P\]]|IP[^v\]])[^\]]*\]", reason)
  if pattern.startswith(r"\[Feature:") else (pattern, reason)
  for pattern, reason in SKIPS[1:])
# On an IPv6-only cluster: the IPv6 specs run (the single-stack list's
# first entry goes), and the dual-stack ones are skipped -- there is one
# family. The optional-feature entry already skips
# [Feature:IPv6DualStack]; this one names the reason first.
SKIPS_IPV6 = ((r"[Dd]ual[- ]?[Ss]tack|\[Feature:IPv6DualStack\]",
               "dual stack: an IPv6-only cluster has one family"),
              ) + SKIPS[1:]
def selection(dual_stack=False, ipv6_only=False):
  """(suites, skips) for a single-stack IPv4, a dual-stack or an
  IPv6-only cluster."""
  if ipv6_only:
    return SUITES, SKIPS_IPV6
  return (SUITES_DUAL, SKIPS_DUAL) if dual_stack else (SUITES, SKIPS)
def suite_of(name, suites=SUITES):
  """The suite a spec belongs to, or None when it is out of scope."""
  for suite, pattern in suites.items():
    if re.search(pattern, name):
      return suite
  return None
def skip_reason(name, skips=SKIPS):
  """Why `name` is skipped by the list, or None when it runs."""
  for pattern, reason in skips:
    if re.search(pattern, name):
      return reason
  return None
def ginkgo_focus(suites=SUITES):
  """One regex selecting every in-scope spec."""
  return "|".join(f"({p})" for p in suites.values())
def ginkgo_skip(skips=SKIPS):
  """One regex skipping every listed spec."""
  return "|".join(f"({p})" for p, _ in skips)
def parse_junit(text):
  """[(name, status, message)] from a ginkgo JUnit report.

  `status` is passed, failed or skipped; a spec ginkgo did not select is
  reported skipped too, and the caller tells the two apart by name.
  """
  out = []
  for case in ET.fromstring(text).iter("testcase"):
    name = case.get("name", "")
    # Ginkgo prefixes the node type.
    if name.startswith("[It] "):
      name = name[len("[It] "):]
    status, message = "passed", ""
    for tag in ("failure", "error"):
      node = case.find(tag)
      if node is not None:
        status = "failed"
        message = (node.get("message") or node.text or "").strip()
        break
    else:
      node = case.find("skipped")
      if node is not None:
        status = "skipped"
        message = (node.get("message") or "").strip()
    # Ginkgo names the suite's own setup nodes; they are not specs.
    if name.startswith(("[SynchronizedBeforeSuite]",
                        "[SynchronizedAfterSuite]", "[BeforeSuite]",
                        "[AfterSuite]", "[ReportAfterSuite]",
                        "[ReportBeforeSuite]", "[DeferCleanup")):
      if status == "failed":
        out.append((name, status, message))
      continue
    out.append((name, status, message))
  return out
def summarize(cases, skips=SKIPS, suites=SUITES):
  """Per-suite counts and failures from parsed JUnit cases.

  Returns {suite: {"passed": n, "failed": n, "skipped_listed": n,
  "skipped_runtime": n, "not_selected": n, "failures": [(name,
  message)], "listed": {reason: n}, "runtime": [(name, message)]}};
  specs out of scope are dropped, and a suite-level setup failure lands
  under "suite". Ginkgo reports a spec it did not select with the bare
  message "skipped": under `--focus` that is "not_selected"; a spec
  that skipped itself says why.
  """
  out = {}
  for name, status, message in cases:
    suite = suite_of(name, suites)
    if suite is None:
      if status != "failed":
        continue
      suite = "suite"
    s = out.setdefault(suite, {
      "passed": 0, "failed": 0, "skipped_listed": 0,
      "skipped_runtime": 0, "not_selected": 0, "failures": [],
      "listed": {}, "runtime": []})
    reason = skip_reason(name, skips)
    if status == "skipped" and reason:
      s["skipped_listed"] += 1
      s["listed"][reason] = s["listed"].get(reason, 0) + 1
    elif status == "skipped" and message == "skipped":
      s["not_selected"] += 1
    elif status == "skipped":
      s["skipped_runtime"] += 1
      s["runtime"].append((name, message))
    elif status == "failed":
      s["failed"] += 1
      s["failures"].append((name, message))
    else:
      s["passed"] += 1
  return out
def report(summary, out=sys.stdout):
  """Print the summary: counts per suite, then every failure's name."""
  for suite in sorted(summary):
    s = summary[suite]
    print(f"\n{suite}: {s['passed']} passed, {s['failed']} failed, "
          f"{s['skipped_listed']} skipped by the list, "
          f"{s['skipped_runtime']} skipped by the test"
          + (f", {s['not_selected']} not selected by --focus"
             if s["not_selected"] else ""), file=out)
    for reason, n in sorted(s["listed"].items()):
      print(f"  skipped {n:3d}  {reason}", file=out)
    for name, message in s["runtime"]:
      first = message.splitlines()[0] if message else ""
      print(f"  SKIP  {name}: {first[:160]}", file=out)
    for name, _ in s["failures"]:
      print(f"  FAIL  {name}", file=out)
def upstream_version(version):
  """The upstream release a server's version is built from: a managed
  cluster's v1.36.4-gke.2377000 runs the tests of v1.36.4, which is what
  dl.k8s.io has. An upstream version is returned as it is."""
  m = re.match(r"v\d+\.\d+\.\d+", version)
  if not m:
    raise ValueError(f"not a Kubernetes version: {version!r}")
  if version[m.end():].startswith(("-alpha", "-beta", "-rc")):
    return version
  return m.group(0)
def fetch_tests(version, cache, opener=urllib.request.urlopen):
  """(e2e.test, ginkgo) of `version`, downloaded into `cache` once."""
  where = pathlib.Path(cache) / version
  e2e, ginkgo = where / "e2e.test", where / "ginkgo"
  if e2e.exists() and ginkgo.exists():
    return e2e, ginkgo
  where.mkdir(parents=True, exist_ok=True)
  tgz = where / "kubernetes-test-linux-amd64.tar.gz"
  if not tgz.exists():
    url = DL.format(version=version)
    print(f"fetching {url}", flush=True)
    with opener(url) as r, open(f"{tgz}.part", "wb") as f:
      while True:
        chunk = r.read(1 << 20)
        if not chunk:
          break
        f.write(chunk)
    pathlib.Path(f"{tgz}.part").rename(tgz)
  wanted = {"kubernetes/test/bin/e2e.test": e2e,
            "kubernetes/test/bin/ginkgo": ginkgo}
  with tarfile.open(tgz) as tar:
    for member in tar:
      if member.name in wanted and member.isfile():
        src = tar.extractfile(member)
        wanted[member.name].write_bytes(src.read())
        wanted[member.name].chmod(0o755)
  missing = [str(p) for p in (e2e, ginkgo) if not p.exists()]
  if missing:
    raise RuntimeError(f"not in {tgz}: {missing}")
  return e2e, ginkgo

def server_version_of(version_doc):
  """The API server's git version from `kubectl version -o json`."""
  return version_doc["serverVersion"]["gitVersion"]

def ginkgo_argv(e2e, ginkgo, kubeconfig, kubectl, report_dir, nodes,
                procs=6, timeout="4h", focus="", dual_stack=False,
                ipv6_only=False):
  """The ginkgo command line that runs the suites on `nodes` nodes."""
  suites, skips = selection(dual_stack, ipv6_only)
  focus = focus or ginkgo_focus(suites)
  return [ginkgo, f"--procs={procs}", f"--timeout={timeout}",
          "--no-color", "--silence-skips", e2e, "--",
          f"--kubeconfig={kubeconfig}", "--provider=skeleton",
          # The specs exec into pods with kubectl; it is not on PATH.
          f"--kubectl-path={pathlib.Path(kubectl).resolve()}",
          # Specs that need N nodes read this, not the API ("Requires
          # at least 2 nodes (not -1)").
          f"--num-nodes={nodes}",
          f"--report-dir={report_dir}", f"--ginkgo.focus={focus}",
          f"--ginkgo.skip={ginkgo_skip(skips)}"]

def run_e2e(argv, log, env, popen=subprocess.Popen, out=sys.stdout):
  """Run the suites, the transcript into `log` and its verdict lines to
  `out`; ginkgo's exit status."""
  print("$", " ".join(map(str, argv)), file=out, flush=True)
  with open(log, "w") as f:
    p = popen(list(map(str, argv)), stdout=subprocess.PIPE,
              stderr=subprocess.STDOUT, text=True, env=env)
    for line in p.stdout:
      f.write(line)
      if line.startswith(("\u2022", "[FAIL]", "Ran ", "FAIL", "PASS", "S ")):
        out.write(line)
        out.flush()
    return p.wait()

def run_suites(version, nodes, kubeconfig, kubectl, work, env, cache=None,
               procs=6, timeout="4h", focus="", dual_stack=False,
               ipv6_only=False, fetch=None, run=None, out=sys.stdout):
  """Fetch the tests of `version`'s upstream release, run the suites,
  report them to `out` and into `work`/results.json; (summary, ginkgo's
  exit status). Raises RuntimeError when ginkgo wrote no report."""
  work = pathlib.Path(work)
  work.mkdir(parents=True, exist_ok=True)
  fetch = fetch or fetch_tests
  run = run or run_e2e
  e2e, ginkgo = fetch(upstream_version(version), cache or work / "cache")
  report_dir = work / "report"
  report_dir.mkdir(exist_ok=True)
  for old in report_dir.glob("junit*.xml"):
    old.unlink()
  argv = ginkgo_argv(e2e, ginkgo, kubeconfig, kubectl, report_dir, nodes,
                     procs=procs, timeout=timeout, focus=focus,
                     dual_stack=dual_stack, ipv6_only=ipv6_only)
  rc = run(argv, work / "e2e.log", env)
  junits = sorted(report_dir.glob("junit*.xml"))
  if not junits:
    raise RuntimeError(f"no JUnit report (ginkgo exited {rc}); see "
                       f"{work / 'e2e.log'}")
  cases = [c for j in junits for c in parse_junit(j.read_text())]
  suites, skips = selection(dual_stack, ipv6_only)
  summary = summarize(cases, skips, suites)
  print(f"\nKubernetes {version}, e2e.test exited {rc}", file=out)
  report(summary, out=out)
  (work / "results.json").write_text(json.dumps(
    {"version": version, "focus": focus or ginkgo_focus(suites),
     "skip": [list(s) for s in skips], "summary": summary}, indent=2))
  return summary, rc

def failed(summary):
  """Whether any suite failed a spec."""
  return any(s["failed"] for s in summary.values())
