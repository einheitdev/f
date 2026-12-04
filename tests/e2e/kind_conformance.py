#!/usr/bin/env python3
"""The upstream sig-network conformance suites against f: kind, NO kube-proxy.

Creates (or, with `--reuse`, uses) a two-node kind cluster with
`disableDefaultCNI: true` and `kubeProxyMode: none`, deploys
deploy/k8s/f-cni.yaml (API seed, NodePorts on), lets workloads run on the
control-plane node too so that "another node" exists, and runs the
upstream `e2e.test` of the cluster's own Kubernetes version over two
suites:

  * NetworkPolicy: `[sig-network] Netpol ...` and the NetworkPolicy API;
  * Services: `[sig-network] Services ...`;
  * with `--dual-stack`, DualStack: `[sig-network] [Feature:IPv6DualStack]
    ...`, the dual-stack specs (ClusterIPs of both families, pod and
    node to Service over IPv6); and the IPv6 specs of the other two are
    no longer skipped (`SKIPS_DUAL`);
  * with `--ipv6-only`, the first two on an IPv6-only cluster (kind's
    `ipFamily: ipv6`): every pod, node and Service has IPv6 alone, the
    IPv6 specs run and the dual-stack ones are skipped (`SKIPS_IPV6`).

`--routing tunnel` runs f with VXLAN between the nodes instead of
native routes; on a dual-stack cluster pods' IPv6 crosses the tunnel
too. An IPv6-only cluster is natively routed: the tunnel's underlay is
IPv4. `--encryption wireguard` sends pods' traffic between the nodes
through WireGuard instead of either (the host kernel, which kind's nodes
share, needs the wireguard module loaded).

What f declares unsupported is skipped by an explicit list, `SKIPS`, each
entry with its reason; everything else in scope runs, documented limits
included, so a failure there is counted rather than hidden. The test
binaries (`kubernetes-test-linux-amd64.tar.gz` from dl.k8s.io) are cached
in `--cache`. The run prints, per suite, how many specs passed, failed,
were skipped by the list and were skipped by the test itself at run
time, then the failures by name; `results.json` in `--work` holds the
same with each failure's message.

Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster at the end.

`--kubeconfig PATH` runs the same suites against a cluster this harness
did not make -- a managed one, such as Google Kubernetes Engine with f
deployed as docs/gke.md says -- with the caller's environment, so the
kubeconfig's credential plugin (gke-gcloud-auth-plugin) finds its binary
and credentials. kind is not needed then, nothing is deployed and
nothing is deleted; the test binaries are those of the upstream release
the server's version names (v1.36.4 for v1.36.4-gke.2377000).
"""

import argparse
import json
import os
import pathlib
import re
import sys
import tempfile

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
# The suites, their selection and the report are kubectl f's
# (kubectl-f/kubectl_f/conformance.py), so that `kubectl f connectivity
# test --conformance` runs on a user's cluster what this runs on kind.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]
                       / "kubectl-f"))
import kind_cni as base  # noqa: E402
from kubectl_f import conformance  # noqa: E402
from kubectl_f.conformance import (  # noqa: E402,F401 - this harness's API
  DL, SKIPS, SKIPS_DUAL, SKIPS_IPV6, SUITES, SUITES_DUAL, fetch_tests,
  ginkgo_focus, ginkgo_skip, parse_junit, report, selection, skip_reason,
  suite_of, summarize, upstream_version)

REPO = base.REPO
KIND_CONFIG = """kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: true
  kubeProxyMode: "none"
  podSubnet: 10.244.0.0/16
  serviceSubnet: 10.96.0.0/16
nodes:
  - role: control-plane
  - role: worker
"""
def kind_config(node_storage=None, dual_stack=False, ipv6_only=False):
  """The kind cluster's config; with `node_storage`, each node's
  containerd keeps its images in a directory of its own under it, not
  in docker's storage (the suites pull a few GB of images). With
  `dual_stack`, a pod and a service subnet of each family (IPv4
  first, so the pods' primary address, which the suites probe, is
  IPv4); with `ipv6_only`, IPv6 subnets alone (`ipFamily: ipv6`)."""
  out = KIND_CONFIG
  subnets4 = "  podSubnet: 10.244.0.0/16\n  serviceSubnet: 10.96.0.0/16\n"
  if dual_stack and ipv6_only:
    raise ValueError("a cluster is dual-stack or IPv6-only, not both")
  if dual_stack:
    out = out.replace(
      subnets4,
      "  ipFamily: dual\n"
      "  podSubnet: 10.244.0.0/16,fd00:10:244::/56\n"
      "  serviceSubnet: 10.96.0.0/16,fd00:10:96::/112\n")
  if ipv6_only:
    out = out.replace(
      subnets4,
      "  ipFamily: ipv6\n"
      "  podSubnet: fd00:10:244::/56\n"
      "  serviceSubnet: fd00:10:96::/112\n")
  if not node_storage:
    return out
  for role in ("control-plane", "worker"):
    out = out.replace(
      f"  - role: {role}\n",
      f"  - role: {role}\n    extraMounts:\n"
      f"      - hostPath: {pathlib.Path(node_storage) / role}\n"
      f"        containerPath: /var/lib/containerd\n")
  return out


def search_domains(resolv_conf):
  """The search domains of a resolv.conf's text, in order."""
  out = []
  for line in resolv_conf.splitlines():
    words = line.split()
    if words and words[0] in ("search", "domain"):
      out += [w.rstrip(".") for w in words[1:] if w.rstrip(".")]
  return list(dict.fromkeys(out))


def corefile_answering(corefile, domains):
  """`corefile` with CoreDNS answering NXDOMAIN itself for names under
  `domains` instead of forwarding them.

  A kind node's resolv.conf is docker's: the host's search domains and
  an IPv4 resolver. On an IPv6-only cluster CoreDNS cannot reach that
  resolver, so a pod's search-list query under a host search domain
  (`x.svc.cluster.local.<domain>`) is SERVFAIL rather than NXDOMAIN,
  and a resolver stops there instead of trying the name as it is: a
  Service's name does not resolve. The test environment's, not f's."""
  if not domains:
    return corefile
  zones = " ".join(domains)
  block = (f"    template ANY ANY {zones} {{\n"
           f"       rcode NXDOMAIN\n"
           f"    }}\n")
  anchor = "    forward . "
  if anchor not in corefile or block in corefile:
    return corefile
  return corefile.replace(anchor, block + anchor, 1)


def answer_search_domains(run, args):
  """On an IPv6-only kind cluster, have CoreDNS answer the host's search
  domains itself (`corefile_answering`) and restart it."""
  resolv = run.sh("docker", "exec", f"{args.name}-control-plane", "cat",
                  "/etc/resolv.conf", quiet=True)
  domains = search_domains(resolv)
  cm = run.kj("-n", "kube-system", "get", "configmap", "coredns")
  corefile = cm["data"]["Corefile"]
  patched = corefile_answering(corefile, domains)
  if patched == corefile:
    return
  print(f"CoreDNS answers NXDOMAIN under {', '.join(domains)}: the "
        f"node's IPv4 resolver is out of an IPv6-only cluster's reach")
  cm["data"]["Corefile"] = patched
  run.k("replace", "-f", "-", stdin=json.dumps(cm))
  run.k("-n", "kube-system", "rollout", "restart", "deployment/coredns")
  run.k("-n", "kube-system", "rollout", "status", "deployment/coredns",
        "--timeout=180s")


def server_version(run):
  """The API server's git version, e.g. v1.35.0."""
  return conformance.server_version_of(json.loads(
    run.k("version", "-o", "json", quiet=True)))


class Existing(base.Run):
  """kubectl against a cluster this harness did not create: the caller's
  environment, with KUBECONFIG, so an exec credential plugin finds its
  binary on PATH and its credentials under HOME."""

  def env(self):
    """The caller's environment and the kubeconfig."""
    return {**os.environ, "KUBECONFIG": str(self.kubeconfig)}


def deploy(run, args, work):
  """Create the cluster, load the images, deploy f, wait for it."""
  if args.node_storage:
    for role in ("control-plane", "worker"):
      (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                     exist_ok=True)
  (work / "kind.yaml").write_text(kind_config(
    args.node_storage, args.dual_stack, getattr(args, "ipv6_only", False)))
  run.sh(args.kind, "create", "cluster", "--name", args.name, "--config",
         work / "kind.yaml", "--kubeconfig", work / "kubeconfig")
  # A local build (f:dev) is known to containerd as docker.io/library/...
  # and loaded by the name docker knows; a released image is pulled by
  # the nodes themselves (loading one pulled with its attestations fails
  # in kind's `ctr import`).
  local = "docker.io/library/"
  refs = [r[len(local):] for r in (args.image, args.compiler_image)
          if r.startswith(local)]
  if refs:
    run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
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
    f'  routing: {args.routing}\n'
    + (f'  encryption: {args.encryption}\n' if args.encryption != "none"
       else "")
    + "".join(f'  {k}: "{v}"\n' for k, v in config_sets(args))))
  print(f"API server {api}:6443 as the seed; routing {args.routing}, "
        f"encryption {args.encryption}")
  run.k("apply", "-f", "-", stdin=manifest)
  # Workloads on both nodes: several Services specs need two schedulable
  # nodes, and the NetworkPolicy specs then cross nodes too.
  run.k("taint", "nodes", "--all",
        "node-role.kubernetes.io/control-plane-", check=False)


def config_sets(args):
  """`--set KEY=VALUE`s as (key, value), in order."""
  out = []
  for item in getattr(args, "set", None) or ():
    key, sep, value = item.partition("=")
    if not sep or not key:
      raise ValueError(f"--set {item!r} is not KEY=VALUE")
    out.append((key, value))
  return out


def wait_ready(run):
  """Every node Ready, every f pod and CoreDNS running."""
  base.wait("every node Ready", lambda: all(
    any(c["type"] == "Ready" and c["status"] == "True"
        for c in n["status"]["conditions"])
    for n in run.kj("get", "nodes")["items"]), timeout=300)
  base.wait("f on every node", lambda: len(base.pods(
    run, "kube-system", "app.kubernetes.io/name=f")) == len(
      run.kj("get", "nodes")["items"]), timeout=300)
  base.wait("CoreDNS ready", lambda: base.pods(
    run, "kube-system", "k8s-app=kube-dns"), timeout=300)


def e2e_argv(e2e, ginkgo, args, work, report_dir, nodes, kubeconfig=None):
  """The ginkgo command line that runs the suites on `nodes` nodes."""
  return conformance.ginkgo_argv(
    e2e, ginkgo, kubeconfig or work / "kubeconfig", args.kubectl,
    report_dir, nodes, procs=args.procs, timeout=args.timeout,
    focus=args.focus, dual_stack=getattr(args, "dual_stack", False),
    ipv6_only=getattr(args, "ipv6_only", False))


def check_args(args):
  """Why the options cannot run together, or None."""
  if args.dual_stack and args.ipv6_only:
    return "--dual-stack and --ipv6-only: a cluster is one or the other"
  if args.ipv6_only and args.routing == "tunnel":
    return ("--ipv6-only needs --routing native: the tunnel's underlay is "
            "IPv4, and an IPv6-only cluster's nodes have no IPv4 address")
  return None


def main():
  """Create or reuse the cluster, fetch the tests, run, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", default="",
                  help="kind's binary (not needed with --kubeconfig)")
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--work",
                  default=str(pathlib.Path(tempfile.gettempdir())
                              / "f-conformance"),
                  help="kubeconfig, logs, reports")
  ap.add_argument("--cache", default="",
                  help="where the upstream test binaries are kept "
                  "(default: <work>/cache)")
  ap.add_argument("--name", default="f-conformance")
  ap.add_argument("--image", default="ghcr.io/einheitdev/f:0.11.0")
  ap.add_argument("--compiler-image",
                  default="ghcr.io/einheitdev/f-compiler:0.11.0")
  ap.add_argument("--routing", choices=("native", "tunnel"),
                  default="native")
  ap.add_argument("--encryption", choices=("none", "wireguard"),
                  default="none",
                  help="wireguard: pods' traffic between the nodes through "
                  "WireGuard (the host needs the wireguard module)")
  ap.add_argument("--procs", type=int, default=6,
                  help="ginkgo's parallel processes")
  ap.add_argument("--timeout", default="4h")
  ap.add_argument("--focus", default="",
                  help="run only specs matching this (default: both "
                  "suites); the skip list still applies")
  ap.add_argument("--node-storage", default="",
                  help="keep each node's containerd (its images) in a "
                  "directory under this one rather than in docker's "
                  "storage; written as root, remove it with sudo")
  ap.add_argument("--dual-stack", action="store_true",
                  help="a dual-stack cluster (ipFamily: dual): every pod "
                  "has an IPv6 address too, and the dual-stack and IPv6 "
                  "specs run as well (SUITES_DUAL, SKIPS_DUAL)")
  ap.add_argument("--ipv6-only", action="store_true",
                  help="an IPv6-only cluster (ipFamily: ipv6): pods, nodes "
                  "and Services have IPv6 alone; the IPv6 specs run and "
                  "the dual-stack ones are skipped (SKIPS_IPV6). Natively "
                  "routed: the tunnel's underlay is IPv4")
  ap.add_argument("--set", action="append", metavar="KEY=VALUE",
                  help="an f-cni-config setting (repeatable), e.g. "
                  "--set flow-records=on")
  ap.add_argument("--reuse", action="store_true",
                  help="the cluster exists and f is deployed on it")
  ap.add_argument("--kubeconfig", default="",
                  help="run against this existing cluster (GKE, any "
                  "cluster with f deployed) in the caller's environment; "
                  "implies --reuse, and --delete does nothing")
  ap.add_argument("--delete", action="store_true",
                  help="delete the cluster at the end")
  args = ap.parse_args()
  problem = check_args(args)
  if problem:
    ap.error(problem)
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  if args.kubeconfig:
    run = Existing(None, args.kubectl,
                   pathlib.Path(args.kubeconfig).resolve(), None)
    args.reuse, args.delete = True, False
  elif not args.kind:
    ap.error("--kind is required unless --kubeconfig names a cluster")
  else:
    run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  summary = None
  try:
    if not args.reuse:
      deploy(run, args, work)
    wait_ready(run)
    if getattr(args, "ipv6_only", False) and not args.kubeconfig:
      answer_search_domains(run, args)
    version = server_version(run)
    nodes = len(run.kj("get", "nodes")["items"])
    summary, _rc = conformance.run_suites(
      version, nodes, run.kubeconfig, args.kubectl, work, run.env(),
      cache=args.cache or None, procs=args.procs, timeout=args.timeout,
      focus=args.focus, dual_stack=args.dual_stack,
      ipv6_only=args.ipv6_only)
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
  if summary is None:
    return 2
  return 1 if conformance.failed(summary) else 0


if __name__ == "__main__":
  sys.exit(main())
