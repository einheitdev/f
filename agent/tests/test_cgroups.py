"""cgroups.py: each hostNetwork pod's cgroup, found by its name.

The trees here are what kubelet makes with each cgroup driver, written
as directories under a temporary root; a cgroup's id is its directory's
inode number, which on cgroup v2 is the kernel's id for it.
"""

import os

import pytest

from f_agent import cgroups

BE = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
BU = "11111111-2222-3333-4444-555555555555"
GU = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"

def _u(uid):
  return uid.replace("-", "_")

# kubelet's tree with the systemd driver, under kind's cgroup root
# (`/kubelet`): every slice named with it.
KIND = [
  "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/"
  f"kubelet-kubepods-besteffort-pod{_u(BE)}.slice/cri-containerd-a1.scope",
  "kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-burstable.slice/"
  f"kubelet-kubepods-burstable-pod{_u(BU)}.slice/cri-containerd-b1.scope",
  f"kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-pod{_u(GU)}.slice/"
  "cri-containerd-c1.scope",
  "system.slice/containerd.service",
  "init.scope",
]
# The systemd driver with no cgroup root of kubelet's own.
SYSTEMD = [
  "kubepods.slice/kubepods-besteffort.slice/"
  f"kubepods-besteffort-pod{_u(BE)}.slice/cri-containerd-a1.scope",
  "kubepods.slice/kubepods-burstable.slice/"
  f"kubepods-burstable-pod{_u(BU)}.slice/cri-containerd-b1.scope",
  f"kubepods.slice/kubepods-pod{_u(GU)}.slice/cri-containerd-c1.scope",
  "system.slice/kubelet.service",
  "user.slice/user-1000.slice/session-1.scope",
]
# The cgroupfs driver.
CGROUPFS = [
  f"kubepods/besteffort/pod{BE}/a1",
  f"kubepods/burstable/pod{BU}/b1",
  f"kubepods/pod{GU}/c1",
  "system.slice/kubelet.service",
]

def _tree(root, paths, v2=True):
  for p in paths:
    os.makedirs(root / p, exist_ok=True)
  if v2:
    (root / "cgroup.controllers").write_text("cpu memory pids\n")
  return root

def _ino(path):
  return os.stat(path).st_ino

@pytest.mark.parametrize("paths", [KIND, SYSTEMD, CGROUPFS],
                         ids=["kind", "systemd", "cgroupfs"])
def test_every_pod_is_found_whatever_the_driver(tmp_path, paths):
  root = _tree(tmp_path, paths)
  got = cgroups.scan(str(root))
  assert set(got) == {BE, BU, GU}
  pods = {cgroups.pod_uid(os.path.basename(os.path.dirname(p))): p
          for p in paths if "pod" in p}
  for uid, p in pods.items():
    # The pod's own cgroup, not a container's below it.
    assert got[uid] == _ino(root / os.path.dirname(p))

def test_a_pod_name_is_one_of_the_drivers_forms():
  assert cgroups.pod_uid(f"kubepods-besteffort-pod{_u(BE)}.slice") == BE
  assert cgroups.pod_uid(f"kubepods-pod{_u(GU)}.slice") == GU
  assert cgroups.pod_uid(f"pod{BE}") == BE
  assert cgroups.pod_uid("cri-containerd-a1.scope") is None
  assert cgroups.pod_uid(f"pod{_u(BE)}") is None
  assert cgroups.pod_uid(f"kubepods-besteffort-pod{BE}.slice") is None
  assert cgroups.pod_uid("kubepods-besteffort.slice") is None

def test_the_walk_does_not_wander_off_kubelets_tree(tmp_path):
  # A pod-like name deep in a tree that is not kubelet's is not looked
  # at: below the top levels the walk follows `kubepods` alone.
  deep = f"a/b/c/d/pod{BE}"
  root = _tree(tmp_path, [deep])
  assert cgroups.scan(str(root)) == {}
  seen = []

  def listdir(path):
    seen.append(os.path.relpath(path, root))
    return os.scandir(path)
  cgroups.scan(str(root), listdir=listdir)
  assert "a/b/c" in seen and "a/b/c/d" not in seen

def test_a_directory_gone_while_read_is_skipped(tmp_path):
  root = _tree(tmp_path, SYSTEMD)

  def listdir(path):
    if path.endswith("kubepods-burstable.slice"):
      raise FileNotFoundError(path)
    return os.scandir(path)
  assert set(cgroups.scan(str(root), listdir=listdir)) == {BE, GU}

@pytest.mark.parametrize("layout,want", [
  ("v2", cgroups.V2), ("hybrid", cgroups.HYBRID), ("v1", cgroups.V1),
  ("empty", cgroups.NONE), ("missing", cgroups.NONE),
])
def test_the_mode_is_what_the_root_holds(tmp_path, layout, want):
  root = tmp_path / "cg"
  if layout == "v2":
    _tree(root, ["kubepods"])
  elif layout == "hybrid":
    _tree(root / "unified", ["init.scope"])
    os.makedirs(root / "memory")
  elif layout == "v1":
    for c in ("cpu", "memory", "pids"):
      os.makedirs(root / c / "kubepods")
  elif layout == "empty":
    os.makedirs(root)
  assert cgroups.mode(str(root)) == want

def test_a_lookup_reads_the_tree_once_and_only_when_asked():
  calls = []

  def scanner(root):
    calls.append(root)
    return {BE: 7}
  lk = cgroups.Lookup("/r", scanner=scanner, moder=lambda r: cgroups.V2)
  assert calls == []
  assert lk.id_of(BE) == 7
  assert lk.id_of(BU) is None
  assert lk.id_of("") is None
  assert calls == ["/r"]

def test_without_cgroup_v2_a_lookup_finds_nothing():
  lk = cgroups.Lookup("/r", scanner=lambda r: {BE: 7},
                      moder=lambda r: cgroups.V1)
  assert lk.mode == cgroups.V1
  assert lk.id_of(BE) is None

def test_a_lookup_over_a_tree(tmp_path):
  root = _tree(tmp_path, KIND)
  lk = cgroups.Lookup(str(root))
  assert lk.mode == cgroups.V2
  assert lk.id_of(BU) == _ino(
    root / os.path.dirname(KIND[1]))

def test_fixed_is_what_it_is_given():
  assert cgroups.Fixed({BE: 9}).id_of(BE) == 9
  assert cgroups.Fixed({BE: 9}, cgroups.HYBRID).id_of(BE) is None
