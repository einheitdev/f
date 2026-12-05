"""Another CNI's datapath, left on the node after it was removed.

Removing a CNI's DaemonSet (`helm uninstall cilium`) stops its agent but
leaves what it put in the kernel: Cilium's `cilium_host`/`cilium_net`/
`cilium_vxlan` devices, its tc programs and pins, and -- with its
kube-proxy replacement -- its socket load balancer on the node's root
cgroup, which `fd` then refuses to translate the node's sockets on top
of (src/sockets.cc). And a CNI configuration that sorts before
`05-f.conflist` wins every pod the kubelet starts.

The agent cannot see cgroup programs (it has no BPF capability), so it
looks for what it can: the old CNI's network devices and configuration
files. Found at start, they are logged as an ERROR naming the step that
removes them (docs/kubernetes.md § From Cilium) and reported in
`/status`, so `kubectl f status` says it beside `fd`'s refusal.
"""

import logging
import os

from f_agent import docs
from f_agent import node

LOG = logging.getLogger("f-agent")

# Network devices only Cilium creates (its `lxc*` pod veths are left out:
# a name that short says too little on its own).
CILIUM_LINKS = ("cilium_host", "cilium_net", "cilium_vxlan",
                "cilium_geneve", "cilium_wg0", "cilium_ipip4",
                "cilium_ipip6")

def cilium_links(sys_class_net="/sys/class/net"):
  """Cilium's devices that exist on this node, sorted."""
  try:
    names = os.listdir(sys_class_net)
  except OSError:
    return []
  return sorted(n for n in names if n in CILIUM_LINKS)

def earlier_configs(conf_dir):
  """CNI configuration files in `conf_dir` that are not f's and sort
  before f's: the kubelet uses the first, so each one wins over f."""
  try:
    names = os.listdir(conf_dir)
  except OSError:
    return []
  return sorted(n for n in names
                if n.endswith((".conf", ".conflist", ".json"))
                and not n.startswith(".") and n < node.CONFLIST)

def find(conf_dir, sys_class_net="/sys/class/net"):
  """{"links": [...], "configs": [...]}: what another CNI left here."""
  return {"links": cilium_links(sys_class_net),
          "configs": earlier_configs(conf_dir) if conf_dir else []}

def message(found):
  """What is wrong and the step that clears it, or None."""
  links, configs = found.get("links") or [], found.get("configs") or []
  parts = []
  if links:
    parts.append(
      "Cilium's datapath is still on this node (devices "
      + ", ".join(links) + "; with its kube-proxy replacement also its "
      "socket load balancer, which fd refuses to run beside): run "
      "Cilium's own `cilium-dbg post-uninstall-cleanup --all-state` on "
      "the node (deploy/k8s/cilium-cleanup.yaml runs it on every node), "
      "or drain and reboot it; then delete this node's f pod")
  if configs:
    parts.append(
      "another CNI's configuration sorts before f's in the CNI "
      "directory and wins every new pod: remove "
      + ", ".join(f"/etc/cni/net.d/{c}" for c in configs))
  if not parts:
    return None
  return "; ".join(parts) + " (" + docs.url("kubernetes.md",
                                            "from-cilium") + ")"

def check(conf_dir, sys_class_net="/sys/class/net", log=LOG):
  """Look once, log an ERROR when something is left; the message or
  None."""
  text = message(find(conf_dir, sys_class_net))
  if text:
    log.error("another CNI's leftovers: %s", text)
  return text
