"""Namespace holders are entered by pidfd, never by /proc/<pid>.

Run under `unshare -p` without `--mount-proc`, /proc is still the
host's, so `/proc/<pid>` names the host's process with that number and
setns(2) on its `ns/net` enters the host's network namespace: every
command after it configures the host's network. The test benches hold
their namespaces with a child process and enter them through a pidfd,
which names the child itself whatever /proc is mounted. These tests
hold `endpoint_oracle._Pod` to that, with fakes and, as root, with a
real namespace, and scan the repository for the pattern coming back.
"""
import os
import re
from pathlib import Path

import pytest

from fwl import bpf_runner, endpoint_oracle

_REPO = Path(__file__).resolve().parents[3]

_SKIP_NO_NETNS = pytest.mark.skipif(
  not bpf_runner.can_build_netns(),
  reason="needs CAP_SYS_ADMIN and CAP_NET_ADMIN for its namespaces")

# A /proc path naming a process by a number held in a variable, then
# one of its namespaces: f"/proc/{pid}/ns/net", "/proc/%d/ns/net",
# "/proc/" + str(pid) + "/ns/net", "/proc/$pid/ns/net".
_BY_PID = re.compile(
  r"/proc/(\{[^}]*\}|%d|%s|\$\{?\w+\}?|\"\s*\+[^+]*\+\s*\")/ns/")


class _Fakes:
  """os.open, os.close and os.setns, recorded."""

  def __init__(self):
    self.opened: list[str] = []
    self.setns: list[tuple[int, int]] = []
    self.closed: list[int] = []

  def open(self, path, flags):
    self.opened.append(path)
    return 100 + len(self.opened)

  def close(self, fd):
    self.closed.append(fd)

  def set(self, fd, kind):
    self.setns.append((fd, kind))


def _fake_pod(monkeypatch, fakes: _Fakes) -> endpoint_oracle._Pod:
  monkeypatch.setattr(endpoint_oracle.os, "open", fakes.open)
  monkeypatch.setattr(endpoint_oracle.os, "close", fakes.close)
  monkeypatch.setattr(endpoint_oracle.os, "setns", fakes.set)
  pod = object.__new__(endpoint_oracle._Pod)
  pod.pid = 4242
  pod._pidfd = 77
  return pod


def test_enter_goes_in_by_the_pidfd_and_back_by_the_thread(monkeypatch):
  fakes = _Fakes()
  pod = _fake_pod(monkeypatch, fakes)
  assert pod.enter(lambda: "inside") == "inside"
  assert fakes.opened == ["/proc/thread-self/ns/net"]
  own = 101
  assert fakes.setns == [(77, os.CLONE_NEWNET), (own, os.CLONE_NEWNET)]
  assert fakes.closed == [own]


def test_enter_never_opens_a_path_with_the_pid(monkeypatch):
  fakes = _Fakes()
  pod = _fake_pod(monkeypatch, fakes)
  pod.enter(lambda: None)
  assert not [p for p in fakes.opened if str(pod.pid) in p]


def test_enter_comes_back_when_fn_raises(monkeypatch):
  fakes = _Fakes()
  pod = _fake_pod(monkeypatch, fakes)

  def boom():
    raise RuntimeError("x")

  with pytest.raises(RuntimeError):
    pod.enter(boom)
  assert fakes.setns[-1] == (101, os.CLONE_NEWNET)
  assert fakes.closed == [101]


def test_the_scan_finds_the_pattern():
  for line in ('os.open(f"/proc/{self.pid}/ns/net", 0)',
               'open("/proc/%d/ns/net" % pid)',
               'p = "/proc/" + str(pid) + "/ns/net"',
               'nsenter --net=/proc/$pid/ns/net',
               'nsenter --net=/proc/${PID}/ns/net'):
    assert _BY_PID.search(line), line
  for line in ('open("/proc/self/ns/net")',
               'open("/proc/thread-self/ns/net")',
               'open("/run/netns/r0")'):
    assert not _BY_PID.search(line), line


def test_nothing_enters_a_namespace_by_proc_pid():
  hits = []
  for top in ("fwl", "tests", "src", "cmd", "agent", "deploy", "ci",
              "kubectl-f"):
    for path in (_REPO / top).rglob("*"):
      if path.suffix not in (".py", ".sh", ".cc", ".h"):
        continue
      if {".venv", "site-packages", "build"} & set(path.parts):
        continue
      if path.resolve() == Path(__file__).resolve():
        continue
      text = path.read_text(encoding="utf-8", errors="replace")
      for n, line in enumerate(text.splitlines(), 1):
        if _BY_PID.search(line):
          hits.append(f"{path.relative_to(_REPO)}:{n}: {line.strip()}")
  assert hits == []


@_SKIP_NO_NETNS
def test_a_real_pod_is_entered_and_left():
  def ino(path):
    return os.stat(path).st_ino

  here = ino("/proc/thread-self/ns/net")
  pod = endpoint_oracle._Pod()
  try:
    inside = pod.enter(lambda: ino("/proc/thread-self/ns/net"))
    again = pod.enter(lambda: ino("/proc/thread-self/ns/net"))
  finally:
    pod.close()
  assert inside != here
  assert inside == again
  assert ino("/proc/thread-self/ns/net") == here
