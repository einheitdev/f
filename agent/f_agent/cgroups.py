"""The cgroup v2 of each hostNetwork pod on the node, by its uid.

docs/kubernetes.md § "hostNetwork pods by name". A FirewallPolicy that
selects a hostNetwork pod decides that pod's connections by name at the
uplink's @tc_egress, where the park reads the cgroup of the socket that
sent each packet (fwl's `pkt.cgroup in <table>`, which walks the
socket's cgroup and its ancestors). kubelet puts each pod's containers
under a cgroup of the pod's own, whichever its cgroup driver:

- systemd: `kubepods.slice/kubepods-<qos>.slice/kubepods-<qos>-pod<uid
  with _ for ->.slice`, the QoS level left out for a Guaranteed pod
  (`kubepods-pod<uid>.slice`), and with a cgroup root of kubelet's own
  every name prefixed with it (kind: `kubelet.slice/kubelet-kubepods
  .slice/kubelet-kubepods-besteffort.slice/kubelet-kubepods-besteffort-
  pod<uid>.slice`);
- cgroupfs: `kubepods/<qos>/pod<uid>`, or `kubepods/pod<uid>`.

So the pod's cgroup is found by its name alone, wherever the tree puts
it (`scan`), and its id is the inode number of its directory, which on
cgroup v2 is the id the kernel gives the cgroup (`cgroup_id`, what
`bpf_skb_ancestor_cgroup_id` answers). The agent reads the node's root
cgroup at `/host/sys/fs/cgroup` (the f DaemonSet's `cgroup` volume, read
only).

Only cgroup v2 (the unified hierarchy alone): a socket's cgroup is its
v2 one, which on cgroup v1 kubelet does not arrange by pod, and on a
hybrid node (v1 controllers, v2 at `unified`) it arranges the v1
hierarchies by pod and leaves the v2 one to systemd. On either the
selection is not honoured (`mode`), and the policy is said PARTIAL
there.
"""

import os
import re

# Where the f DaemonSet mounts the node's root cgroup into the agent.
ROOT = "/host/sys/fs/cgroup"

# The modes `mode` tells apart.
V2 = "v2"
HYBRID = "hybrid"
V1 = "v1"
NONE = "none"

# A pod's cgroup, by either driver: systemd's slice (uid with `_`) or
# cgroupfs' directory (uid with `-`).
_SYSTEMD = re.compile(
  r"(?:^|-)pod([0-9a-f]{8}(?:_[0-9a-f]{4}){3}_[0-9a-f]{12})\.slice$")
_CGROUPFS = re.compile(
  r"^pod([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})$")
# How deep the walk looks for kubelet's tree: kind puts the pods four
# levels below the node's root (kubelet.slice, kubepods, the QoS class,
# the pod), a kubelet under a slice of its own one more.
DEPTH_MAX = 6

def mode(root=ROOT):
  """`V2` where `root` is the unified hierarchy (cgroup2 mounted there:
  it has `cgroup.controllers`), `HYBRID` where it holds v1 controllers
  and the unified hierarchy at `unified`, `V1` where it holds v1 alone,
  `NONE` where there is nothing to read."""
  if os.path.exists(os.path.join(root, "cgroup.controllers")):
    return V2
  if os.path.exists(os.path.join(root, "unified", "cgroup.controllers")):
    return HYBRID
  if os.path.isdir(root) and os.listdir(root):
    return V1
  return NONE

def pod_uid(name):
  """The pod uid a cgroup directory's name is the pod cgroup of, or
  None for any other directory."""
  m = _SYSTEMD.search(name)
  if m:
    return m.group(1).replace("_", "-")
  m = _CGROUPFS.match(name)
  return m.group(1) if m else None

def _kubelets(name):
  """Whether a directory may hold kubelet's tree (a pod's cgroup is
  under `kubepods` by either driver)."""
  return "kubepods" in name

def scan(root=ROOT, listdir=os.scandir, depth_max=DEPTH_MAX):
  """{pod uid: cgroup id} of every pod cgroup under `root`. The walk
  goes into every directory of the top `depth_max - 3` levels (where
  kubelet's own cgroup root may be) and below them only into kubelet's
  (`kubepods`), and not into a pod's (its containers are no pods).
  A directory that goes away while it is read is skipped."""
  out = {}

  def walk(path, depth):
    try:
      entries = list(listdir(path))
    except OSError:
      return
    for e in entries:
      try:
        if not e.is_dir(follow_symlinks=False):
          continue
        uid = pod_uid(e.name)
        if uid is not None:
          out[uid] = e.inode()
          continue
        if depth + 1 < depth_max and (depth < depth_max - 3
                                      or _kubelets(e.name)):
          walk(e.path, depth + 1)
      except OSError:
        continue
  walk(root, 0)
  return out

class Lookup:
  """The node's pods' cgroups as one pass of the agent reads them: the
  mode and the tree read at most once, when first asked (a pass with no
  hostNetwork pod to decide by name reads nothing)."""

  def __init__(self, root=ROOT, scanner=scan, moder=mode):
    self.root = root
    self._scanner = scanner
    self._moder = moder
    self._mode = None
    self._ids = None

  @property
  def mode(self):
    """`V2`, `HYBRID`, `V1` or `NONE` (`mode`)."""
    if self._mode is None:
      self._mode = self._moder(self.root)
    return self._mode

  def id_of(self, uid):
    """The cgroup id of the pod with `uid`, or None where the node has
    no cgroup of it (yet: kubelet makes it as it starts the pod) or no
    cgroup v2."""
    if self.mode != V2 or not uid:
      return None
    if self._ids is None:
      self._ids = self._scanner(self.root)
    return self._ids.get(uid)

class Fixed:
  """A Lookup of given ids, for tests and the offline tools."""

  def __init__(self, ids, mode_=V2):
    self.mode = mode_
    self._ids = dict(ids)

  def id_of(self, uid):
    """The given id of `uid`, or None."""
    return self._ids.get(uid) if self.mode == V2 else None
