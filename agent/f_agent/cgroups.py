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

**As the pod starts** (`Watch`, `Feed`). Each pass reads the tree
(`Lookup`), but a pass runs on a change of the cluster or every
`--resync` seconds, and kubelet makes the pod's cgroup after the API
says the pod is on the node: a connection the pod opens before the
table holds its cgroup is the node's. So the agent also watches
kubelet's tree with inotify(7) and, the moment a pod cgroup appears
whose pod a FirewallPolicy selects here (what the last pass wanted,
`Plan.cgroup_wants`), writes its id into the policy's table itself, a
write of one entry to fd (without inotify to spare, it reads kubelet's
directories every 50 ms instead: `Poll`). kubelet makes the pod's
cgroup before the runtime creates the pod's sandbox and starts its
containers, so the entry is there before the pod's first process runs
as long as the write beats the runtime: on kind the entry was in the
table half a second or more before (docs/kubernetes.md § "hostNetwork
pods by name"). Most often the pass that the pod's
scheduling starts finds the cgroup already there and writes it; the
watch is for the pass that read the tree a moment too early.
"""

import ctypes
import ctypes.util
import logging
import os
import re
import select
import struct
import threading
import time

LOG = logging.getLogger("f-agent")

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

def _descends(name, depth, depth_max=DEPTH_MAX):
  """Whether the walk goes into directory `name`, found in a directory
  `depth` levels below the root: every directory of the top
  `depth_max - 3` levels (where kubelet's own cgroup root may be), and
  below them only kubelet's (`kubepods`). Never into a pod's (its
  containers are no pods: `pod_uid` is asked first)."""
  return depth + 1 < depth_max and (depth < depth_max - 3
                                    or _kubelets(name))

def walk(root, on_dir, on_pod, listdir=os.scandir, depth_max=DEPTH_MAX,
         depth=0):
  """The walk of `scan` from `root`, `depth` levels below the node's
  root cgroup: `on_dir(path, depth)` for `root` and every directory it
  goes into (`_descends`), before it is read, and `on_pod(uid, id)` for
  every pod cgroup it finds. A directory that goes away while it is
  read is skipped."""

  def go(path, d):
    on_dir(path, d)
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
          on_pod(uid, e.inode())
          continue
        if _descends(e.name, d, depth_max):
          go(e.path, d + 1)
      except OSError:
        continue
  go(root, depth)

def scan(root=ROOT, listdir=os.scandir, depth_max=DEPTH_MAX):
  """{pod uid: cgroup id} of every pod cgroup under `root` (`walk`)."""
  out = {}
  walk(root, lambda _p, _d: None, out.__setitem__, listdir=listdir,
       depth_max=depth_max)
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

# inotify(7): what the watch asks for and reads.
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ONLYDIR = 0x01000000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000
# A directory made, moved in or removed, of each watched directory.
WATCH_MASK = (IN_CREATE | IN_MOVED_TO | IN_DELETE | IN_DELETE_SELF
              | IN_ONLYDIR)
_EVENT = struct.Struct("iIII")

# How often the tree is read without inotify (`Poll`), and how often
# all of it, for a directory of kubelet's made since.
POLL_S = 0.05
POLL_FULL = 5.0

def parse_events(buf):
  """[(wd, mask, name)] of a read of an inotify descriptor."""
  out = []
  i = 0
  while i + _EVENT.size <= len(buf):
    wd, mask, _cookie, n = _EVENT.unpack_from(buf, i)
    i += _EVENT.size
    name = buf[i:i + n].split(b"\0", 1)[0].decode(errors="replace")
    i += n
    out.append((wd, mask, name))
  return out

class Inotify:
  """An inotify(7) descriptor, by libc (Python has no binding)."""

  def __init__(self):
    self._libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6",
                             use_errno=True)
    self.fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
    if self.fd < 0:
      e = ctypes.get_errno()
      raise OSError(e, f"inotify_init1: {os.strerror(e)}")

  def add(self, path, mask=WATCH_MASK):
    """The watch descriptor of `path`; OSError when it cannot be
    watched (gone, or the user's watches used up)."""
    wd = self._libc.inotify_add_watch(self.fd, os.fsencode(path), mask)
    if wd < 0:
      e = ctypes.get_errno()
      raise OSError(e, f"inotify_add_watch {path}: {os.strerror(e)}")
    return wd

  def read(self, timeout):
    """The events that came within `timeout` seconds (none: [])."""
    ready, _, _ = select.select([self.fd], [], [], timeout)
    if not ready:
      return []
    try:
      return parse_events(os.read(self.fd, 64 * 1024))
    except BlockingIOError:
      return []

  def close(self):
    """Closes the descriptor, and every watch with it."""
    os.close(self.fd)

class Watch:
  """kubelet's tree under the node's root cgroup, watched: `on_pod(uid,
  id)` as each pod cgroup appears (and for each already there when the
  watch starts), `on_gone(uid)` as one is removed.

  Every directory `walk` goes into is watched, so a QoS slice or a
  cgroup root of kubelet's made later is watched as it appears (and
  read at once, for what was made in it before the watch was). An
  overflow of the event queue reads the whole tree again.

  Where inotify cannot be had (the node's root has used up its
  `fs.inotify.max_user_instances`, 128 by default, which every
  container's runtime, systemd and kubelet draw on), it reads kubelet's
  directories every `poll` seconds instead (`Poll`): a few directories
  listed, and the whole tree every `POLL_FULL` seconds for a slice of
  kubelet's made since."""

  def __init__(self, root, on_pod, on_gone=lambda _uid: None,
               notify=Inotify, listdir=os.scandir, depth_max=DEPTH_MAX,
               poll=POLL_S):
    self.root = root
    self._on_pod = on_pod
    self._on_gone = on_gone
    self._notify = notify
    self._listdir = listdir
    self._depth_max = depth_max
    self._poll = poll
    self.ino = None
    # Without inotify: what reads the tree on a timer instead.
    self.poller = None
    # Watch descriptor -> (path, depth below the root), and the paths.
    self.dirs = {}
    self._watched = set()
    self.stop = threading.Event()
    self.thread = None

  def open(self):
    """Watches the tree and reads it once; without inotify, reads it on
    a timer from then on (`Poll`)."""
    try:
      self.ino = self._notify()
    except OSError as exc:
      LOG.warning("cgroups: no inotify (%s); reading kubelet's tree every "
                  "%.0f ms instead", exc, self._poll * 1000)
      self.poller = Poll(self.root, self._on_pod, self._on_gone,
                         listdir=self._listdir, depth_max=self._depth_max)
      self.poller.once(full=True)
      return
    self._read_all()

  def start(self):
    """`open`, then follows the tree on a thread of its own."""
    self.open()
    self.thread = threading.Thread(target=self._run, name="cgroup-watch",
                                   daemon=True)
    self.thread.start()

  def _add(self, path, depth):
    if path in self._watched:
      return
    try:
      wd = self.ino.add(path)
    except OSError as exc:
      LOG.debug("cgroups: cannot watch %s: %s", path, exc)
      return
    self.dirs[wd] = (path, depth)
    self._watched.add(path)

  def _read_all(self):
    walk(self.root, self._add, self._on_pod, listdir=self._listdir,
         depth_max=self._depth_max)

  def handle(self, events):
    """Acts on a read's events (`Inotify.read`)."""
    for wd, mask, name in events:
      if mask & IN_Q_OVERFLOW:
        LOG.info("cgroups: the watch's queue overflowed; reading the "
                 "tree again")
        self._read_all()
        continue
      if mask & (IN_IGNORED | IN_DELETE_SELF):
        gone = self.dirs.pop(wd, None)
        if gone is not None:
          self._watched.discard(gone[0])
        continue
      if not mask & IN_ISDIR or wd not in self.dirs:
        continue
      parent, depth = self.dirs[wd]
      path = os.path.join(parent, name)
      uid = pod_uid(name)
      if mask & IN_DELETE:
        if uid is not None:
          self._on_gone(uid)
        continue
      if uid is not None:
        try:
          cid = os.stat(path, follow_symlinks=False).st_ino
        except OSError:
          continue
        self._on_pod(uid, cid)
      elif _descends(name, depth, self._depth_max):
        walk(path, self._add, self._on_pod, listdir=self._listdir,
             depth_max=self._depth_max, depth=depth + 1)

  def _run(self):
    if self.poller is not None:
      self.poller.run(self.stop, self._poll)
      return
    while not self.stop.is_set():
      try:
        events = self.ino.read(0.5)
      except OSError as exc:
        LOG.warning("cgroups: the watch stopped: %s", exc)
        return
      try:
        self.handle(events)
      except Exception:  # noqa: BLE001 - the passes still read the tree
        LOG.exception("cgroups: the watch failed on an event")

  def close(self):
    """Stops the thread and drops every watch."""
    self.stop.set()
    if self.thread is not None:
      self.thread.join(timeout=2.0)
    if self.ino is not None:
      self.ino.close()

class Poll:
  """kubelet's tree read on a timer, for a node with no inotify to spare
  (`Watch`): each round lists the directories of kubelet's tree the
  last full read found (those below a `kubepods` one: where the pods'
  cgroups are made), and every `full_every` seconds the whole tree.
  `on_pod` for each pod cgroup new since the last round; `on_gone` for
  each gone, said by the full reads alone (a pod found elsewhere than
  kubelet's tree is not in the rounds between)."""

  def __init__(self, root, on_pod, on_gone, listdir=os.scandir,
               depth_max=DEPTH_MAX, clock=time.monotonic):
    self.root = root
    self._on_pod = on_pod
    self._on_gone = on_gone
    self._listdir = listdir
    self._depth_max = depth_max
    self._clock = clock
    # path -> depth of kubelet's directories, listed each round.
    self.dirs = {}
    self.known = {}
    self._full_at = None

  def once(self, full=False):
    """One round: kubelet's directories, or with `full` the tree."""
    found = {}
    if full or not self.dirs:
      dirs = {}

      def keep(path, depth):
        if _kubelets(os.path.relpath(path, self.root)):
          dirs[path] = depth
      walk(self.root, keep, found.__setitem__, listdir=self._listdir,
           depth_max=self._depth_max)
      self.dirs = dirs
      self._full_at = self._clock()
      for uid in set(self.known) - set(found):
        self._on_gone(uid)
        del self.known[uid]
    else:
      for path, depth in list(self.dirs.items()):
        try:
          entries = list(self._listdir(path))
        except OSError:
          self.dirs.pop(path, None)
          continue
        for e in entries:
          try:
            if not e.is_dir(follow_symlinks=False):
              continue
            uid = pod_uid(e.name)
            if uid is not None:
              found[uid] = e.inode()
            elif e.path not in self.dirs and _descends(
                e.name, depth, self._depth_max):
              # A QoS slice made since: listed from the next round.
              self.dirs[e.path] = depth + 1
          except OSError:
            continue
    for uid, cid in found.items():
      if self.known.get(uid) != cid:
        self._on_pod(uid, cid)
        self.known[uid] = cid

  def run(self, stop, every, full_every=POLL_FULL):
    """Rounds every `every` seconds until `stop` is set."""
    while not stop.wait(every):
      try:
        self.once(full=self._clock() - self._full_at >= full_every)
      except Exception:  # noqa: BLE001 - the passes still read the tree
        LOG.exception("cgroups: a read of kubelet's tree failed")

class Feed:
  """Writes a selected hostNetwork pod's cgroup into its policies'
  tables as the cgroup appears (`Watch`), between the agent's passes.

  After each pass the agent says which pods' cgroups it wants in which
  tables, and what the tables it wrote hold (`publish`); a cgroup that
  appears for a wanted pod is written at once by `write(op, table,
  entry)` (one entry to fd), and `wake()` asks for a pass, which takes
  it into the plan. One the watch saw that the pass did not (it came
  as the pass ran) is written by `publish`. An entry written here that
  no pass took and no pod wants any more is removed again, so nothing
  stays in fd that its tables' owner, the reconciler, does not know."""

  def __init__(self, write, wake=lambda: None, start=None,
               clock=time.monotonic):
    self._write = write
    self._wake = wake
    self._start = start
    self._clock = clock
    self.started = False
    self._lock = threading.Lock()
    # uid -> cgroup id, as the watch saw them.
    self.ids = {}
    # uid -> the tables that want its cgroup; table -> what the last
    # pass wrote there; (table, id) -> uid of what this wrote itself.
    self._wants = {}
    self._tables = {}
    self._mine = {}
    # uid -> when the watch first saw its cgroup; and the uids whose
    # entry has been said in the log.
    self._seen = {}
    self._said = set()
    # (uid, table, cgroup id, seconds from the event to the written
    # entry) of the last writes, for the log and tests.
    self.written = []

  def _put(self, uid, cid, seen):
    """Writes `cid` into each table that wants `uid` and lacks it;
    whether any was written. Called with the lock held."""
    wrote = False
    for t in self._wants.get(uid, ()):
      if str(cid) in self._tables.get(t, ()) or (t, cid) in self._mine:
        continue
      if not self._write("add", t, str(cid)):
        continue
      self._mine[(t, cid)] = uid
      took = self._clock() - seen
      self.written.append((uid, t, cid, took))
      del self.written[:-64]
      self._said.add(uid)
      wrote = True
      LOG.info("cgroups: pod %s's cgroup %s written into %s %.1f ms after "
               "it appeared", uid, cid, t, took * 1000)
    return wrote

  def start_watch(self, start):
    """What `publish` calls, once, to start the watch."""
    self._start = start

  def created(self, uid, cid):
    """The watch's: pod `uid`'s cgroup `cid` is there."""
    seen = self._clock()
    with self._lock:
      self.ids[uid] = cid
      self._seen.setdefault(uid, seen)
      wrote = self._put(uid, cid, seen)
    if wrote:
      self._wake()

  def gone(self, uid):
    """The watch's: pod `uid`'s cgroup was removed."""
    with self._lock:
      self.ids.pop(uid, None)
      self._seen.pop(uid, None)

  def publish(self, wants, tables, active=True):
    """A pass's: `wants` {uid: [table]} of the selected hostNetwork
    pods on the node, `tables` {table: entries} as the pass wrote them.
    `active`: some FirewallPolicy decides hostNetwork pods by name here,
    which starts the watch (`start`) the first time."""
    if active and not self.started and self._start is not None:
      self.started = True
      try:
        self._start()
      except OSError as exc:
        LOG.warning("cgroups: no watch of kubelet's tree (%s); a "
                    "hostNetwork pod's cgroup is found by the passes "
                    "alone", exc)
    seen = self._clock()
    wrote = False
    with self._lock:
      self._wants = {u: tuple(ts) for u, ts in wants.items()}
      wanted = {t for ts in self._wants.values() for t in ts}
      self._tables = {t: set(tables.get(t, ())) for t in wanted}
      for (t, cid), uid in list(self._mine.items()):
        if str(cid) in self._tables.get(t, ()):
          # The pass wrote it too: the reconciler's from now on.
          del self._mine[(t, cid)]
        elif t not in self._wants.get(uid, ()):
          self._write("del", t, str(cid))
          del self._mine[(t, cid)]
      for uid, cid in self.ids.items():
        wrote = self._put(uid, cid, seen) or wrote
      self._say_passes(seen)
    if wrote:
      self._wake()

  def _say_passes(self, now):
    """Says, once a wanted pod, when the pass wrote its cgroup itself
    (it was there before the pass read the tree), against when the
    watch saw it appear: the agent's log is where its timing is read
    (`tests/e2e/kind_l7.py`, L20). Called with the lock held."""
    self._said &= set(self._wants)
    for uid, ts in self._wants.items():
      cid = self.ids.get(uid)
      if uid in self._said or cid is None:
        continue
      held = [t for t in ts if str(cid) in self._tables.get(t, ())]
      if not held:
        continue
      self._said.add(uid)
      LOG.info("cgroups: pod %s's cgroup %s in %s by the pass, %.1f ms "
               "after it appeared", uid, cid, ", ".join(held),
               (now - self._seen.get(uid, now)) * 1000)

def fd_writer(fd):
  """`Feed`'s `write` through an fdctl client: one entry, one batch;
  False when fd refused it (the table is not loaded yet: the pass
  that loads it writes it) or did not answer."""

  def write(op, table, entry):
    try:
      reply = fd.table_batch([{"op": op, "table": table,
                               "entries": [entry]}])
    except Exception as exc:  # noqa: BLE001 - the passes write it
      LOG.debug("cgroups: %s %s %s: %s", op, table, entry, exc)
      return False
    if reply.get("error"):
      LOG.debug("cgroups: %s %s %s: %s", op, table, entry, reply["error"])
      return False
    return True
  return write
