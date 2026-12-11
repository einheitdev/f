#!/usr/bin/env python3
"""kubectl f on a fresh kind cluster: install, status, connectivity test.

The install-and-operate surface as a stranger meets it. Creates a
two-node kind cluster with no CNI (`disableDefaultCNI: true`; with
`--kube-proxy`, kind's kube-proxy stays, else `kubeProxyMode: none`),
loads the images, then:

  1. installs f with `kubectl f install --platform kind` (or, with
     `--helm HELM`, `helm install` of deploy/helm/f with default values
     but the images and, without kube-proxy, the documented line's
     `api-host`, `api-port` and `nodeports=1`, as `kubectl f install`
     sets them on kind), which waits
     until f is every node's network;
  2. `kubectl f status` must exit 0;
  3. `kubectl f connectivity test` must exit 0 (every check PASS or
     SKIP).

`--dual-stack` makes the cluster dual-stack, `--encryption wireguard`
installs with WireGuard between the nodes (the host needs the module).
Never touches the machine's own network: everything runs inside kind's
node containers. `--delete` removes the cluster and the node storage.
"""

import argparse
import os
import pathlib
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_cni as base  # noqa: E402
import kind_conformance as kc  # noqa: E402

REPO = base.REPO

def cluster_config(args):
  """kind's config for the shape asked."""
  text = kc.kind_config(args.node_storage, dual_stack=args.dual_stack)
  if args.kube_proxy:
    text = text.replace('  kubeProxyMode: "none"\n', "")
  return text

def kubectl_f(run, args, *argv, timeout=1800):
  """Run kubectl f against the cluster; its exit status. Its output goes
  to the terminal as it comes."""
  cmd = [sys.executable, "-m", "kubectl_f", "--kubectl", args.kubectl,
         "--kubeconfig", str(run.kubeconfig), *argv]
  print("$ kubectl f " + " ".join(argv), flush=True)
  env = dict(run.env(), PYTHONPATH=str(REPO / "kubectl-f"),
             PYTHONDONTWRITEBYTECODE="1")
  proc = subprocess.run(cmd, env=env, timeout=timeout, check=False)
  return proc.returncode

def api_seed(slices):
  """`--set-string` arguments for the chart's API seed (`api-host`,
  `api-port`) from the `kubernetes` Service's EndpointSlices, or none
  when they name no address. A cluster without kube-proxy needs it
  (deploy/k8s/f-cni.yaml's header; `kubectl f install` sets it on kind):
  a new node's agent has nothing else to reach the API by."""
  for s in slices:
    port = next((p.get("port") for p in s.get("ports") or ()
                 if p.get("name") in ("https", None)), 443)
    for e in s.get("endpoints") or ():
      for addr in e.get("addresses") or ():
        return ["--set-string", f"config.api-host={addr}",
                "--set-string", f"config.api-port={port}"]
  return []

def helm_install(run, args):
  """deploy/helm/f with default values but the images, and without
  kube-proxy the documented line for such a cluster (kubernetes.md § With
  Helm, quickstart-kind.md): the API seed, which no default can know, and
  `nodeports=1`, since nothing else serves NodePorts there."""
  img, tag = args.image.rsplit(":", 1)
  cimg, ctag = args.compiler_image.rsplit(":", 1)
  seed = []
  if not args.kube_proxy:
    seed = api_seed(run.kj("-n", "default", "get", "endpointslices", "-l",
                           "kubernetes.io/service-name=kubernetes")["items"])
    seed += ["--set-string", "config.nodeports=1"]
  run.sh(args.helm, "install", "f", REPO / "deploy" / "helm" / "f",
         "--namespace", "kube-system", "--kubeconfig", run.kubeconfig,
         "--set", f"image.repository={img}", "--set", f"image.tag={tag}",
         "--set", f"compilerImage.repository={cimg}",
         "--set", f"compilerImage.tag={ctag}", *seed)

def wait_status(run, args, timeout=600):
  """Poll `kubectl f status` until it exits 0; its last status."""
  deadline = time.time() + timeout
  rc = None
  while time.time() < deadline:
    rc = kubectl_f(run, args, "status")
    if rc == 0:
      return 0
    time.sleep(10)
  return rc

def clear_storage(path):
  """Node storage is written as root inside the nodes: removed from a
  container, without sudo."""
  path = pathlib.Path(path)
  if not path.exists():
    return
  subprocess.run(["docker", "run", "--rm", "-v", f"{path}:/x",
                  "--entrypoint", "sh", base.AGNHOST, "-c",
                  "rm -rf /x/* /x/.[!.]*"], check=False)
  try:
    path.rmdir()
  except OSError as exc:
    print(f"node storage {path}: {exc}")

def main():
  """Create, install, check, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kind", required=True)
  ap.add_argument("--kubectl", required=True)
  ap.add_argument("--helm", default="",
                  help="install with this helm and deploy/helm/f instead")
  ap.add_argument("--name", default="f-ops")
  ap.add_argument("--work", default=str(pathlib.Path(tempfile.gettempdir())
                                        / "f-ops"))
  ap.add_argument("--image", default="docker.io/library/f:dev")
  ap.add_argument("--compiler-image",
                  default="docker.io/library/f-compiler:dev")
  ap.add_argument("--node-storage", default="")
  ap.add_argument("--dual-stack", action="store_true")
  ap.add_argument("--kube-proxy", action="store_true",
                  help="keep kind's kube-proxy")
  ap.add_argument("--encryption", choices=("wireguard",), default=None)
  ap.add_argument("--delete", action="store_true")
  args = ap.parse_args()
  args.kubectl = str(pathlib.Path(args.kubectl).resolve())
  work = pathlib.Path(args.work)
  work.mkdir(parents=True, exist_ok=True)
  run = base.Run(args.kind, args.kubectl, work / "kubeconfig", args.name)
  results = {}
  try:
    if args.node_storage:
      for role in ("control-plane", "worker"):
        (pathlib.Path(args.node_storage) / role).mkdir(parents=True,
                                                       exist_ok=True)
    (work / "kind.yaml").write_text(cluster_config(args))
    run.sh(args.kind, "create", "cluster", "--name", args.name,
           "--config", work / "kind.yaml", "--kubeconfig",
           work / "kubeconfig")
    local = "docker.io/library/"
    refs = [r[len(local):] for r in (args.image, args.compiler_image)
            if r.startswith(local)]
    # The test pods' agnhost the nodes pull themselves: kind's import
    # refuses an image pulled with its attestations.
    if refs:
      run.sh(args.kind, "load", "docker-image", "--name", args.name, *refs)
    if args.helm:
      helm_install(run, args)
      results["install"] = wait_status(run, args)
    else:
      argv = ["install", "--platform", "kind", "--image", args.image,
              "--compiler-image", args.compiler_image]
      if args.encryption:
        argv += ["--encryption", args.encryption]
      results["install"] = kubectl_f(run, args, *argv)
    results["status"] = kubectl_f(run, args, "status")
    results["connectivity"] = kubectl_f(run, args, "connectivity", "test")
  except Exception as exc:  # noqa: BLE001 - report what ran, then why
    print(f"\nstopped: {exc}", flush=True)
    results["error"] = 1
  finally:
    if args.delete:
      run.sh(args.kind, "delete", "cluster", "--name", args.name,
             check=False)
      if args.node_storage:
        clear_storage(args.node_storage)
  print("\n" + ", ".join(f"{k}: exit {v}" for k, v in results.items()))
  return 0 if results and not any(results.values()) else 1

if __name__ == "__main__":
  os.environ.setdefault("PYTHONDONTWRITEBYTECODE", "1")
  sys.exit(main())
