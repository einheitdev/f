"""kubectl f: f as a Kubernetes CNI, installed, checked and tested.

`kubectl f install` puts f on a kind, GKE or EKS cluster;
`kubectl f status` says, node by node, whether f is healthy there;
`kubectl f connectivity test` deploys a small test set and says what
works; `kubectl f explain` asks a node's agent what would happen to a
packet, and `kubectl f simulate` which policy would decide it, with
FirewallPolicies proposed; `kubectl f policy test` checks
FirewallPolicies, offline, as every node's agent will. Everything goes
through `kubectl` (kube.py), so whatever the kubeconfig needs to
authenticate works unchanged.
"""

import importlib.resources

def _read(name):
  return importlib.resources.files("kubectl_f").joinpath(name).read_text(
    encoding="utf-8")

def _version():
  try:
    return _read("VERSION").strip()
  except OSError:
    return "unknown"

__version__ = _version()

def manifest_text():
  """deploy/k8s/f-cni.yaml as this CLI's release has it."""
  return _read("f-cni.yaml")
