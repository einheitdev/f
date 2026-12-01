"""Kernel oracle for socket-level Services: real sockets in a cgroup.

A cgroup `sock_addr` program cannot be exercised by BPF_PROG_TEST_RUN:
the kernel has no test-run for the type, and what the program does --
rewrite the address a `connect()` or `sendto()` goes to, and the one
`recvfrom()` and `getpeername()` give back -- only exists inside those
system calls. So this oracle makes the system calls.

In a child process in a fresh network namespace (the "node") it:

  * puts every backend address of the case, and the case's bind
    addresses, on `lo`, and serves each backend on TCP and UDP: a TCP
    connection is sent the backend's own `<address>:<port>` and closed,
    a UDP datagram answered with it. A frontend is on no interface and
    has no route, so a connect or send left untranslated fails with
    ENETUNREACH -- it cannot reach anything by accident;
  * loads the socket object, seeds its maps (the frontend and backend
    tables, the selection maps `fd` would derive, and the namespace
    cookie `fd` writes), and attaches its four programs to a cgroup it
    CREATES for the run, `/sys/fs/cgroup/fwl-sock-oracle.<pid>`, which
    it removes again when the run ends -- never to the root, and never
    to a cgroup it did not make;
  * runs a worker process that moves itself into that cgroup before it
    opens a socket and performs the case's operations one at a time,
    reporting for each: the socket's cookie, its address before and
    after, which backend answered, what `getpeername()` / `recvfrom()`
    said, and the errno of a refusal. A second worker, in a namespace
    of its own, is a pod's socket;
  * applies a case's table changes to the maps between operations, as
    `fd` would, and reads `fwl_sock_stats` at the end.

The servers run in the oracle's own process, outside the cgroup, so
their sockets are not translated. Needs root (CAP_SYS_ADMIN for the
namespace and the cgroup, CAP_BPF); without it `run` raises
`bpf_runner.BpfUnavailable`.
"""

from __future__ import annotations

import ctypes
import errno
import ipaddress
import json
import os
import selectors
import socket
import struct
import subprocess
import sys
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import bpf_runner
from . import emitter
from .netns_oracle import NetnsError

CGROUP_ROOT = Path("/sys/fs/cgroup")
CGROUP_PREFIX = "fwl-sock-oracle."
# <linux/bpf.h> enum bpf_attach_type.
ATTACH_TYPES = {
  "connect4": 10,
  "connect6": 11,
  "sendmsg4": 14,
  "sendmsg6": 15,
  "recvmsg4": 19,
  "recvmsg6": 20,
  "getpeername4": 29,
  "getpeername6": 30,
}
_BPF_F_ALLOW_MULTI = 1 << 1
# <asm-generic/socket.h>
_SO_COOKIE = 57
_SO_NETNS_COOKIE = 71
_TIMEOUT_S = 2.0


@dataclass
class SockRun:
  """What the kernel did with each operation of a case."""
  # One report per step: a dict for an operation (see `_worker_op`),
  # None for a table step.
  reports: list[dict | None]
  # `fwl_sock_stats` slots moved, by lower-case name.
  stats: dict[str, int] = field(default_factory=dict)


def run(c_source: str, map_init: dict[str, dict[bytes, bytes]],
        steps: list[dict], backends: list[str],
        addresses: list[str]) -> SockRun:
  """Run a case's operations through the socket object, for real.

  `steps` are dicts: `{"op": "connect"|"sendto", "proto": "tcp"|"udp",
  "dst": "a:p", "bind": "a:p"|None, "socket": name|None, "netns":
  "host"|"other"}`, `{"writes": {map: {key hex: value hex | None}}}`,
  or `{"age": {map: ns}}` (every entry of the map made `ns` older).
  `backends` are served (`<address>:<port>`, TCP and UDP); `addresses`
  are put on `lo` for a socket to bind to.
  """
  if not bpf_runner.can_build_netns():
    raise bpf_runner.BpfUnavailable(
      "the socket oracle needs CAP_SYS_ADMIN and CAP_NET_ADMIN for its "
      "namespace and its cgroup")
  if not (CGROUP_ROOT / "cgroup.controllers").exists():
    raise bpf_runner.BpfUnavailable(
      f"the socket oracle needs cgroup v2 at {CGROUP_ROOT}")
  with bpf_runner.compile_c(c_source) as prog:
    request = {
      "obj": str(prog.obj_path),
      "map_init": {
        name: {k.hex(): v.hex() for k, v in entries.items()}
        for name, entries in map_init.items()
      },
      "steps": steps,
      "backends": backends,
      "addresses": addresses,
      "stat_names": emitter.sock_stat_names(c_source),
      # The IPv6 programs too, when the object has them.
      "programs": {
        **emitter.SOCK_PROGRAMS,
        **(emitter.SOCK6_PROGRAMS if "fwl_sock_conn6" in c_source
           else {})},
    }
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    proc = subprocess.run(
      [sys.executable, "-m", "fwl.sock_oracle"],
      input=json.dumps(request).encode(), capture_output=True, env=env,
      preexec_fn=lambda: os.unshare(os.CLONE_NEWNET), timeout=120,
      check=False,
    )
  if proc.returncode != 0:
    raise NetnsError(
      "socket oracle failed: " + proc.stderr.decode("utf-8", "replace"))
  out = json.loads(proc.stdout)
  return SockRun(reports=out["reports"], stats=out["stats"])


# --- the child: everything below runs inside the node namespace ------


def _sh(*args: str) -> None:
  proc = subprocess.run(args, capture_output=True, check=False)
  if proc.returncode != 0:
    raise RuntimeError(f"{' '.join(args)}: "
                       f"{proc.stderr.decode('utf-8', 'replace').strip()}")


def _split(text: str) -> tuple[str, int]:
  """`a:p` or `[a6]:p` -> (address, port)."""
  host, port = text.rsplit(":", 1)
  return host.strip("[]"), int(port)


def _family(host: str) -> int:
  return socket.AF_INET6 if ":" in host else socket.AF_INET


def _text(host: str, port: int) -> str:
  """The `.sock` spelling: brackets around an IPv6 address."""
  return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


class _Servers:
  """Every backend, on TCP and UDP, answering with its own name."""

  def __init__(self, backends: list[str]):
    self.sel = selectors.DefaultSelector()
    self.socks = []
    for text in backends:
      host, port = _split(text)
      name = _text(str(ipaddress.ip_address(host)), port).encode()
      fam = _family(host)
      t = socket.socket(fam, socket.SOCK_STREAM)
      t.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
      t.bind((host, port))
      t.listen(64)
      t.setblocking(False)
      self.sel.register(t, selectors.EVENT_READ, ("tcp", name))
      u = socket.socket(fam, socket.SOCK_DGRAM)
      u.bind((host, port))
      u.setblocking(False)
      self.sel.register(u, selectors.EVENT_READ, ("udp", name))
      self.socks += [t, u]
    self.stop = threading.Event()
    self.thread = threading.Thread(target=self._serve, daemon=True)
    self.thread.start()

  def _serve(self) -> None:
    while not self.stop.is_set():
      for key, _ in self.sel.select(timeout=0.1):
        kind, name = key.data
        try:
          if kind == "tcp":
            conn, _ = key.fileobj.accept()
            conn.sendall(name)
            # The server closes first, so the client's bound port does
            # not sit in TIME_WAIT for the next socket bound to it.
            conn.close()
          else:
            _, addr = key.fileobj.recvfrom(64)
            key.fileobj.sendto(name, addr)
        except OSError:
          pass

  def close(self) -> None:
    self.stop.set()
    self.thread.join(timeout=2)
    for s in self.socks:
      s.close()


class _Worker:
  """A process in the test cgroup that performs operations on request."""

  def __init__(self, cgroup: Path, own_netns: bool):
    env = dict(os.environ)
    env["PYTHONPATH"] = str(Path(__file__).resolve().parent.parent)
    args = [sys.executable, "-m", "fwl.sock_oracle", "--worker",
            str(cgroup)]
    if own_netns:
      args.append("--own-netns")
    self.proc = subprocess.Popen(
      args, stdin=subprocess.PIPE, stdout=subprocess.PIPE, env=env,
      text=True)
    ready = self.proc.stdout.readline()
    if ready.strip() != "ready":
      raise RuntimeError(f"socket worker did not start: {ready!r}")

  def do(self, op: dict) -> dict:
    self.proc.stdin.write(json.dumps(op) + "\n")
    self.proc.stdin.flush()
    line = self.proc.stdout.readline()
    if not line:
      raise RuntimeError("socket worker died")
    return json.loads(line)

  def close(self) -> None:
    try:
      self.proc.stdin.close()
      self.proc.wait(timeout=5)
    except (OSError, subprocess.TimeoutExpired):
      self.proc.kill()
      self.proc.wait()


def _netns_cookie() -> int:
  s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
  try:
    raw = s.getsockopt(socket.SOL_SOCKET, _SO_NETNS_COOKIE, 8)
  finally:
    s.close()
  return struct.unpack("=Q", raw)[0]


def _bind_attach(libbpf) -> None:
  libbpf.bpf_prog_attach.restype = ctypes.c_int
  libbpf.bpf_prog_attach.argtypes = [
    ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
  libbpf.bpf_prog_detach2.restype = ctypes.c_int
  libbpf.bpf_prog_detach2.argtypes = [
    ctypes.c_int, ctypes.c_int, ctypes.c_int]


def _write_maps(libbpf, obj, writes: dict[str, dict[str, str | None]]):
  for name, entries in writes.items():
    puts = {bytes.fromhex(k): bytes.fromhex(v)
            for k, v in entries.items() if v is not None}
    dels = [bytes.fromhex(k) for k, v in entries.items() if v is None]
    if puts:
      bpf_runner._populate_map(libbpf, obj, name, puts)
    if dels:
      bpf_runner._delete_from_map(libbpf, obj, name, dels)


def _make_cgroup() -> Path:
  path = CGROUP_ROOT / f"{CGROUP_PREFIX}{os.getpid()}"
  path.mkdir()
  return path


def _remove_cgroup(path: Path) -> None:
  # Only a cgroup this oracle made: the guard is the name, checked
  # again here so no caller can hand it the root or anybody else's.
  if path.parent != CGROUP_ROOT or not path.name.startswith(CGROUP_PREFIX):
    raise RuntimeError(f"refusing to remove {path}")
  procs = (path / "cgroup.procs").read_text().split()
  for pid in procs:
    try:
      os.kill(int(pid), 9)
    except OSError:
      pass
  for _ in range(50):
    try:
      path.rmdir()
      return
    except OSError as exc:
      if exc.errno != errno.EBUSY:
        raise
      threading.Event().wait(0.05)
  path.rmdir()


def _child(request: dict[str, Any]) -> dict[str, Any]:
  _sh("ip", "link", "set", "lo", "up")
  addrs = set(request["addresses"])
  addrs |= {_split(b)[0] for b in request["backends"]}
  for a in sorted(addrs):
    if ipaddress.ip_address(a).version == 6:
      # No duplicate-address detection: the address is usable at once.
      _sh("ip", "-6", "addr", "add", f"{a}/128", "dev", "lo", "nodad")
    else:
      _sh("ip", "addr", "add", f"{a}/32", "dev", "lo")
  servers = _Servers(request["backends"])
  libbpf = bpf_runner._open_libbpf()
  _bind_attach(libbpf)
  obj = libbpf.bpf_object__open_file(request["obj"].encode(), None)
  if not obj:
    raise RuntimeError("bpf_object__open_file failed")
  cgroup = None
  cg_fd = -1
  attached: list[tuple[int, int]] = []
  workers: dict[str, _Worker] = {}
  try:
    if libbpf.bpf_object__load(obj) != 0:
      raise RuntimeError(
        f"bpf_object__load failed: errno {ctypes.get_errno()}")
    init = {name: {bytes.fromhex(k): bytes.fromhex(v)
                   for k, v in entries.items()}
            for name, entries in request["map_init"].items()}
    for name, entries in init.items():
      bpf_runner._populate_map(libbpf, obj, name, entries)
    # What `fd` writes: the namespace whose sockets are translated.
    bpf_runner._populate_map(
      libbpf, obj, emitter.SOCK_CFG_MAP,
      {struct.pack("=I", 0): struct.pack("=Q", _netns_cookie())})
    before = bpf_runner.read_percpu_slots(
      libbpf, obj, emitter.SOCK_STATS_MAP.encode())
    cgroup = _make_cgroup()
    cg_fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
    for hook, prog_name in request["programs"].items():
      prog = libbpf.bpf_object__find_program_by_name(
        obj, prog_name.encode())
      if not prog:
        raise RuntimeError(f"no program {prog_name}")
      pfd = libbpf.bpf_program__fd(prog)
      if libbpf.bpf_prog_attach(pfd, cg_fd, ATTACH_TYPES[hook],
                                _BPF_F_ALLOW_MULTI) != 0:
        raise RuntimeError(
          f"attach {prog_name}: errno {ctypes.get_errno()}")
      attached.append((pfd, ATTACH_TYPES[hook]))
    reports: list[dict | None] = []
    for step in request["steps"]:
      if "writes" in step:
        _write_maps(libbpf, obj, step["writes"])
        reports.append(None)
        continue
      if "age" in step:
        for name, ns in step["age"].items():
          bpf_runner.age_map(libbpf, obj, name, int(ns))
        reports.append(None)
        continue
      where = step.get("netns", "host")
      if where not in workers:
        workers[where] = _Worker(cgroup, where != "host")
      reports.append(workers[where].do(step))
    after = bpf_runner.read_percpu_slots(
      libbpf, obj, emitter.SOCK_STATS_MAP.encode())
    names = {int(k): v for k, v in request["stat_names"].items()}
    stats = {names.get(slot, str(slot)): after[slot] - before.get(slot, 0)
             for slot in after if after[slot] != before.get(slot, 0)}
    return {"reports": reports, "stats": stats}
  finally:
    for w in workers.values():
      w.close()
    for pfd, kind in attached:
      libbpf.bpf_prog_detach2(pfd, cg_fd, kind)
    if cg_fd >= 0:
      os.close(cg_fd)
    if cgroup is not None:
      _remove_cgroup(cgroup)
    libbpf.bpf_object__close(obj)
    servers.close()


# --- the worker: a process in the test cgroup -------------------------


def _name(s: socket.socket) -> list:
  """The bound address (an int, of either family) and port."""
  host, port = s.getsockname()[:2]
  return [int(ipaddress.ip_address(host)), port]


def _worker_op(op: dict, socks: dict[str, socket.socket]) -> dict:
  """One operation. The report: `cookie`; `pre` / `post`, the socket's
  bound address and port before and after; `verdict` -- translated,
  refused (EPERM) or untranslated (any other failure: the frontend is
  unreachable here); `backend`, the name the server answered with;
  `seen`, what getpeername / recvfrom said; `errno`."""
  tcp = op["proto"] == "tcp"
  name = op.get("socket")
  s = socks.get(name) if name else None
  if s is None:
    s = socket.socket(_family(_split(op["dst"])[0]),
                      socket.SOCK_STREAM if tcp else socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.settimeout(_TIMEOUT_S)
    if op.get("bind"):
      s.bind(_split(op["bind"]))
    if name:
      socks[name] = s
  report: dict[str, Any] = {
    "cookie": struct.unpack(
      "=Q", s.getsockopt(socket.SOL_SOCKET, _SO_COOKIE, 8))[0],
    "pre": _name(s),
  }
  dst = _split(op["dst"])
  try:
    if op["op"] == "connect":
      s.connect(dst)
      if not tcp:
        s.send(b"?")
      data = s.recv(64)
      peer = s.getpeername()
    else:
      s.sendto(b"?", dst)
      data, peer = s.recvfrom(64)
    report.update(verdict="translated", backend=data.decode(),
                  seen=_text(str(ipaddress.ip_address(peer[0])),
                             peer[1]))
  except PermissionError as exc:
    report.update(verdict="refused", errno=exc.errno)
  except OSError as exc:
    report.update(verdict="untranslated", errno=exc.errno or 0)
  report["post"] = _name(s)
  if not name:
    s.close()
  return report


def _worker(cgroup: str, own_netns: bool) -> int:
  # Into the cgroup before any socket exists: a socket's cgroup is the
  # one its process was in when it was made.
  Path(cgroup, "cgroup.procs").write_text(str(os.getpid()))
  if own_netns:
    os.unshare(os.CLONE_NEWNET)
  socks: dict[str, socket.socket] = {}
  print("ready", flush=True)
  for line in sys.stdin:
    op = json.loads(line)
    print(json.dumps(_worker_op(op, socks)), flush=True)
  return 0


def main() -> int:
  """Child entry point: a JSON request on stdin, a JSON result on stdout;
  with `--worker <cgroup>`, a worker."""
  if len(sys.argv) >= 3 and sys.argv[1] == "--worker":
    return _worker(sys.argv[2], "--own-netns" in sys.argv[3:])
  request = json.loads(sys.stdin.buffer.read())
  json.dump(_child(request), sys.stdout)
  return 0


if __name__ == "__main__":
  sys.exit(main())
