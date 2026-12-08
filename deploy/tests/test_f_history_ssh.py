"""f-history's push over SSH, to a git server in a container.

Runs with F_TEST_DOCKER=1 and docker (deploy/image/git_server.py starts
the server on docker's bridge, published on 127.0.0.1 only; nothing
here reaches another host). It pushes with the deploy key f-history
makes, pins the server's host key on the first push, refuses a server
that answers with another host key, and tries a refused push again.
"""

import json
import os
import shutil
import socket
import sys
import time

import pytest

import f_history as fh

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "image"))
import git_server  # noqa: E402  pylint: disable=wrong-import-position

pytestmark = pytest.mark.skipif(
  os.environ.get("F_TEST_DOCKER") != "1" or not shutil.which("docker") or
  not shutil.which("ssh") or not shutil.which("git"),
  reason="F_TEST_DOCKER=1, docker, ssh and git are needed")

NAME = "f-history-ssh-test"

class Box(fh.System):
  """A box whose fd and features the test says; git and ssh are real."""

  def __init__(self):
    self.t = time.time()

  def run(self, argv, timeout=120, env=None, stdin=None):
    if argv[:2] == ["fctl", "status"]:
      return 0, json.dumps({"fd_version": "0.17.0"}) + "\n", ""
    if argv[:2] == ["f-sysconf", "features"] or argv[0] == "systemctl":
      return 0, "", ""
    return super().run(argv, timeout, {**(env or {}),
                                       "GIT_CONFIG_GLOBAL": "/dev/null"},
                       stdin)

  def now(self):
    return self.t

  def sleep(self, s):
    self.t += s

  def hostname(self):
    return "gw1"

def _free_port():
  with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    return s.getsockname()[1]

def _wait_ssh(port, limit=30):
  end = time.time() + limit
  while time.time() < end:
    try:
      with socket.create_connection(("127.0.0.1", port), timeout=2) as s:
        if s.recv(4).startswith(b"SSH"):
          return
    except OSError:
      time.sleep(0.5)
  raise AssertionError("the git server did not answer")

@pytest.fixture(name="server")
def fixture_server():
  port = _free_port()
  fingerprints = git_server.up(NAME, port)
  _wait_ssh(port)
  yield port, fingerprints
  git_server.down(NAME)

def test_push_with_the_deploy_key_and_a_pinned_host_key(server, tmp_path):
  port, fingerprints = server
  root = str(tmp_path)
  os.makedirs(os.path.join(root, "etc/f"))
  with open(os.path.join(root, "etc/f/system.yaml"), "w") as f:
    f.write("hostname: gw1\n")
  h = fh.History(root, Box(), out=open(os.devnull, "w"))
  url = f"ssh://git@127.0.0.1:{port}/srv/git/config.git"
  got = h.set_remote(url)
  # Not yet allowed: the push is refused, and tried again later.
  first = h.record()
  assert not first["push"]["ok"]
  assert "Permission denied" in h.status()["push"]["error"]
  git_server.key(NAME, got["public_key"])
  h.sys.t += 61
  assert h.push(if_due=True)["ok"]
  st = h.status()
  assert not st["behind"]
  # The host key it pinned is the server's.
  assert st["host_keys"] and any(
    k.split()[1] in " ".join(fingerprints) for k in st["host_keys"])
  landed = git_server.log(NAME, "config.git", "gw1")
  assert len(landed) == 1 and "the box <f@gw1>" in landed[0]

def test_a_server_with_another_host_key_is_refused(server, tmp_path):
  port, _ = server
  root = str(tmp_path)
  os.makedirs(os.path.join(root, "etc/f"))
  with open(os.path.join(root, "etc/f/system.yaml"), "w") as f:
    f.write("hostname: gw1\n")
  h = fh.History(root, Box(), out=open(os.devnull, "w"))
  got = h.set_remote(f"ssh://git@127.0.0.1:{port}/srv/git/config.git")
  git_server.key(NAME, got["public_key"])
  assert h.record()["push"]["ok"]
  # The same address, another server: new host keys.
  git_server.up(NAME, port)
  _wait_ssh(port)
  git_server.key(NAME, got["public_key"])
  with open(os.path.join(root, "etc/f/system.yaml"), "w") as f:
    f.write("hostname: gw2\n")
  pushed = h.record()["push"]
  assert not pushed["ok"]
  assert "HOST IDENTIFICATION HAS CHANGED" in h.status()["push"]["error"] \
    or "Host key verification failed" in h.status()["push"]["error"]
  assert git_server.log(NAME, "config.git", "gw1") == []
