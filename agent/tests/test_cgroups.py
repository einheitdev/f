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

# The watch: kubelet's tree followed with inotify(7) as pods start.

def _watch(root, depth_max=cgroups.DEPTH_MAX):
  seen, gone = [], []
  w = cgroups.Watch(str(root), lambda u, i: seen.append((u, i)),
                    gone.append, depth_max=depth_max)
  w.open()
  return w, seen, gone

def _settle(w, rounds=3):
  for _ in range(rounds):
    w.handle(w.ino.read(0.2))

def test_the_watch_reads_what_is_there_when_it_starts(tmp_path):
  root = _tree(tmp_path, KIND)
  w, seen, _ = _watch(root)
  try:
    assert {u for u, _ in seen} == {BE, BU, GU}
    assert dict(seen)[BE] == _ino(root / os.path.dirname(KIND[0]))
    # The QoS slices are watched, and not the pods' own cgroups.
    watched = {os.path.relpath(p, root) for p, _ in w.dirs.values()}
    assert ("kubelet.slice/kubelet-kubepods.slice/"
            "kubelet-kubepods-besteffort.slice") in watched
    assert not any(cgroups.pod_uid(os.path.basename(p)) for p in watched)
  finally:
    w.close()

def test_a_pod_cgroup_made_later_is_seen_as_it_is_made(tmp_path):
  root = _tree(tmp_path, SYSTEMD)
  w, seen, gone = _watch(root)
  try:
    seen.clear()
    uid = "22222222-3333-4444-5555-666666666666"
    pod = (root / "kubepods.slice/kubepods-besteffort.slice"
           / f"kubepods-besteffort-pod{_u(uid)}.slice")
    os.mkdir(pod)
    _settle(w)
    assert seen == [(uid, _ino(pod))]
    os.rmdir(pod)
    _settle(w)
    assert gone == [uid]
  finally:
    w.close()

def test_a_slice_made_later_is_watched_and_read(tmp_path):
  # kubelet's tree itself made after the watch started (kubelet started
  # after f): watched as it appears, and what was made in it before the
  # watch reached it is read.
  root = _tree(tmp_path, ["system.slice/kubelet.service"])
  w, seen, _ = _watch(root)
  try:
    assert seen == []
    qos = root / "kubepods.slice" / "kubepods-burstable.slice"
    os.makedirs(qos / f"kubepods-burstable-pod{_u(BU)}.slice")
    _settle(w)
    assert (BU, _ino(qos / f"kubepods-burstable-pod{_u(BU)}.slice")) in seen
    os.mkdir(qos / f"kubepods-burstable-pod{_u(GU)}.slice")
    _settle(w)
    assert {u for u, _ in seen} == {BU, GU}
  finally:
    w.close()

def test_a_directory_off_kubelets_tree_is_not_followed(tmp_path):
  root = _tree(tmp_path, ["a/b/c"])
  w, seen, _ = _watch(root)
  try:
    os.mkdir(root / "a/b/c/d")
    os.mkdir(root / "a/b/c/d" / f"pod{BE}")
    _settle(w)
    assert seen == []
  finally:
    w.close()

class _Ino:
  """An inotify of given events."""

  def __init__(self):
    self.paths = {}

  def add(self, path, mask=cgroups.WATCH_MASK):
    return self.paths.setdefault(path, len(self.paths) + 1)

  def read(self, _timeout):
    return []

  def close(self):
    pass

def test_an_overflow_reads_the_tree_again(tmp_path):
  root = _tree(tmp_path, CGROUPFS)
  seen = []
  w = cgroups.Watch(str(root), lambda u, i: seen.append(u), notify=_Ino)
  w.open()
  assert sorted(seen) == sorted([BE, BU, GU])
  seen.clear()
  w.handle([(-1, cgroups.IN_Q_OVERFLOW, "")])
  assert sorted(seen) == sorted([BE, BU, GU])

def test_a_removed_directory_is_watched_no_more(tmp_path):
  root = _tree(tmp_path, CGROUPFS)
  w = cgroups.Watch(str(root), lambda u, i: None, notify=_Ino)
  w.open()
  wd = next(k for k, (p, _) in w.dirs.items()
            if p.endswith("kubepods/besteffort"))
  w.handle([(wd, cgroups.IN_IGNORED, "")])
  assert wd not in w.dirs
  # An event of a descriptor it no longer has is nothing.
  w.handle([(wd, cgroups.IN_CREATE | cgroups.IN_ISDIR, f"pod{BU}")])

def test_events_are_read_from_the_kernels_layout():
  name = b"kubepods-pod1.slice"
  pad = name + b"\0" * (32 - len(name))
  buf = (cgroups._EVENT.pack(3, cgroups.IN_CREATE | cgroups.IN_ISDIR, 0,
                             len(pad)) + pad
         + cgroups._EVENT.pack(1, cgroups.IN_Q_OVERFLOW, 0, 0))
  assert cgroups.parse_events(buf) == [
    (3, cgroups.IN_CREATE | cgroups.IN_ISDIR, "kubepods-pod1.slice"),
    (1, cgroups.IN_Q_OVERFLOW, "")]

# The feed: a wanted pod's cgroup written as it appears.

class _Fd:
  """fd's tables as the feed writes them; `refuse` the tables it has
  not loaded."""

  def __init__(self, refuse=()):
    self.ops = []
    self.refuse = set(refuse)

  def write(self, op, table, entry):
    if table in self.refuse:
      return False
    self.ops.append((op, table, entry))
    return True

def _feed(fd=None):
  fd = fd or _Fd()
  woken = []
  started = []
  f = cgroups.Feed(fd.write, wake=lambda: woken.append(1),
                   start=lambda: started.append(1))
  return f, fd, woken, started

def test_a_wanted_pods_cgroup_is_written_as_it_appears():
  f, fd, woken, started = _feed()
  f.publish({BE: ["a_cg", "b_cg"]}, {"a_cg": set(), "b_cg": set()})
  assert started == [1]
  f.created(BE, 77)
  assert fd.ops == [("add", "a_cg", "77"), ("add", "b_cg", "77")]
  assert woken == [1]
  assert [(u, t, i) for u, t, i, _ in f.written] == [
    (BE, "a_cg", 77), (BE, "b_cg", 77)]
  # Seen again (an overflow's read): nothing written twice.
  f.created(BE, 77)
  assert len(fd.ops) == 2

def test_a_pod_not_wanted_is_remembered_not_written():
  f, fd, woken, _ = _feed()
  f.publish({}, {})
  f.created(BE, 77)
  assert fd.ops == [] and woken == []
  # The pass that wants it, which did not see it, writes it.
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  assert fd.ops == [("add", "a_cg", "77")]
  assert woken == [1]

def test_what_the_pass_wrote_is_not_written_again():
  f, fd, _, _ = _feed()
  f.publish({BE: ["a_cg"]}, {"a_cg": {"77"}})
  f.created(BE, 77)
  assert fd.ops == []

def test_an_entry_of_its_own_no_pod_wants_is_taken_out():
  f, fd, _, _ = _feed()
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  f.created(BE, 77)
  # A pass that ran before the cgroup came: still wanted, kept.
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  assert fd.ops == [("add", "a_cg", "77")]
  # The pod is gone before any pass took its entry: taken out again.
  f.gone(BE)
  f.publish({}, {})
  assert fd.ops[-1] == ("del", "a_cg", "77")

def test_an_entry_the_pass_took_is_the_reconcilers():
  f, fd, _, _ = _feed()
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  f.created(BE, 77)
  f.publish({BE: ["a_cg"]}, {"a_cg": {"77"}})
  f.publish({}, {})
  # The reconciler removes it with the pod: not the feed.
  assert fd.ops == [("add", "a_cg", "77")]

def test_a_table_fd_has_not_loaded_is_written_by_a_later_publish():
  fd = _Fd(refuse={"a_cg"})
  f, fd, woken, _ = _feed(fd)
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  f.created(BE, 77)
  assert fd.ops == [] and woken == []
  fd.refuse.clear()
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  assert fd.ops == [("add", "a_cg", "77")]

def test_the_watch_starts_once_and_only_when_needed():
  f, _, _, started = _feed()
  f.publish({}, {}, active=False)
  assert started == []
  f.publish({}, {"a_cg": set()})
  f.publish({}, {"a_cg": set()})
  assert started == [1]

def test_a_watch_that_cannot_start_leaves_the_passes():
  def fail():
    raise OSError(24, "too many open files")
  f = cgroups.Feed(lambda *a: True, start=fail)
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  assert f.started

def test_the_fd_writer_is_one_entry_a_batch():
  class Client:
    def __init__(self, reply):
      self.reply = reply
      self.batches = []

    def table_batch(self, ops):
      self.batches.append(ops)
      if isinstance(self.reply, Exception):
        raise self.reply
      return self.reply
  c = Client({"ok": True})
  assert cgroups.fd_writer(c)("add", "a_cg", "77")
  assert c.batches == [[{"op": "add", "table": "a_cg", "entries": ["77"]}]]
  assert not cgroups.fd_writer(Client({"error": "no table a_cg"}))(
    "add", "a_cg", "77")
  assert not cgroups.fd_writer(Client(OSError("gone")))("add", "a_cg", "7")

def test_a_real_start_and_close(tmp_path):
  root = _tree(tmp_path, SYSTEMD)
  f, fd, woken, _ = _feed()
  w = cgroups.Watch(str(root), f.created, f.gone)
  f.start_watch(w.start)
  f.publish({GU: ["a_cg"]}, {"a_cg": set()})
  try:
    # GU's cgroup was there before the watch: read as it started.
    assert fd.ops == [("add", "a_cg", str(_ino(
      root / os.path.dirname(SYSTEMD[2]))))]
    uid = "33333333-4444-5555-6666-777777777777"
    f.publish({uid: ["a_cg"]}, {"a_cg": {fd.ops[0][2]}})
    pod = root / f"kubepods.slice/kubepods-pod{_u(uid)}.slice"
    os.mkdir(pod)
    for _ in range(50):
      if len(fd.ops) > 1:
        break
      w.thread.join(0.05)
    assert fd.ops[-1] == ("add", "a_cg", str(_ino(pod)))
  finally:
    w.close()

# Without inotify: the tree read on a timer.

def test_without_inotify_the_watch_reads_the_tree_on_a_timer(tmp_path):
  def none():
    raise OSError(24, "Too many open files")
  root = _tree(tmp_path, SYSTEMD)
  seen = []
  w = cgroups.Watch(str(root), lambda u, i: seen.append(u), notify=none,
                    poll=0.01)
  w.start()
  try:
    assert w.ino is None and w.poller is not None
    assert sorted(seen) == sorted([BE, BU, GU])
    uid = "44444444-5555-6666-7777-888888888888"
    os.mkdir(root / f"kubepods.slice/kubepods-pod{_u(uid)}.slice")
    for _ in range(100):
      if uid in seen:
        break
      w.stop.wait(0.01)
    assert seen.count(uid) == 1
  finally:
    w.close()

@pytest.mark.parametrize("paths", [KIND, SYSTEMD, CGROUPFS],
                         ids=["kind", "systemd", "cgroupfs"])
def test_a_round_lists_kubelets_directories_alone(tmp_path, paths):
  root = _tree(tmp_path, paths)
  seen, gone = [], []
  p = cgroups.Poll(str(root), lambda u, i: seen.append((u, i)), gone.append)
  p.once(full=True)
  assert {u for u, _ in seen} == {BE, BU, GU}
  listed = []

  def listdir(path):
    listed.append(os.path.relpath(path, root))
    return os.scandir(path)
  p._listdir = listdir
  seen.clear()
  p.once()
  # Nothing new, nothing said; and only kubelet's tree was read.
  assert seen == [] and gone == []
  assert listed and all("kubepods" in d for d in listed)
  assert not any("system.slice" in d for d in listed)

def test_a_round_finds_a_pod_and_a_qos_slice_made_since(tmp_path):
  root = _tree(tmp_path, CGROUPFS)
  seen, gone = [], []
  p = cgroups.Poll(str(root), lambda u, i: seen.append(u), gone.append)
  p.once(full=True)
  seen.clear()
  uid = "55555555-6666-7777-8888-999999999999"
  os.makedirs(root / "kubepods" / "guaranteed")
  p.once()
  os.mkdir(root / "kubepods" / "guaranteed" / f"pod{uid}")
  p.once()
  assert seen == [uid]
  # A pod gone is said by the next full read.
  os.rmdir(root / "kubepods" / "guaranteed" / f"pod{uid}")
  p.once()
  assert gone == []
  p.once(full=True)
  assert gone == [uid]

def test_the_rounds_read_the_whole_tree_every_so_often(tmp_path):
  root = _tree(tmp_path, ["system.slice/kubelet.service"])
  now = [0.0]
  seen = []
  p = cgroups.Poll(str(root), lambda u, i: seen.append(u), lambda u: None,
                   clock=lambda: now[0])
  stop = cgroups.threading.Event()
  p.once(full=True)
  assert p.dirs == {}
  # kubelet's tree made after the last full read: found by the next.
  os.makedirs(root / "kubepods.slice" / f"kubepods-pod{_u(GU)}.slice")
  now[0] = cgroups.POLL_FULL + 1

  def two_rounds(timeout):
    if len(calls) == 2:
      stop.set()
    calls.append(timeout)
    return stop.is_set()
  calls = []
  stop.wait = two_rounds
  p.run(stop, 0.0)
  assert seen == [GU]

def test_a_cgroup_the_pass_wrote_is_said_once(caplog):
  now = [10.0]
  f = cgroups.Feed(_Fd().write, clock=lambda: now[0])
  f.created(BE, 77)
  now[0] = 10.25
  with caplog.at_level("INFO", logger="f-agent"):
    f.publish({BE: ["a_cg"]}, {"a_cg": {"77"}})
    f.publish({BE: ["a_cg"]}, {"a_cg": {"77"}})
  said = [r.getMessage() for r in caplog.records]
  assert said == [f"cgroups: pod {BE}'s cgroup 77 in a_cg by the pass, "
                  "250.0 ms after it appeared"]

def test_a_cgroup_the_feed_wrote_is_said_as_written(caplog):
  fd = _Fd()
  f = cgroups.Feed(fd.write)
  f.publish({BE: ["a_cg"]}, {"a_cg": set()})
  with caplog.at_level("INFO", logger="f-agent"):
    f.created(BE, 77)
    f.publish({BE: ["a_cg"]}, {"a_cg": {"77"}})
  said = [r.getMessage() for r in caplog.records]
  assert len(said) == 1
  assert said[0].startswith(f"cgroups: pod {BE}'s cgroup 77 written into "
                            "a_cg ")
