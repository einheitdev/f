"""The agent's ZMTP client against a real libzmq REP socket (through
ctypes, so the test needs libzmq5 and not pyzmq)."""

import ctypes
import ctypes.util
import json
import os
import threading

import pytest

from f_agent import fdctl

_LIB = ctypes.util.find_library("zmq")
pytestmark = pytest.mark.skipif(_LIB is None, reason="libzmq is not here")
ZMQ_REP = 4
ZMQ_LINGER = 17

class Rep:
  """A libzmq REP socket answering `n` requests with `reply(bytes)`."""

  def __init__(self, path, n, reply):
    self.z = ctypes.CDLL(_LIB, use_errno=True)
    self.z.zmq_ctx_new.restype = ctypes.c_void_p
    self.z.zmq_socket.restype = ctypes.c_void_p
    self.z.zmq_socket.argtypes = [ctypes.c_void_p, ctypes.c_int]
    self.z.zmq_bind.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    self.z.zmq_recv.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.c_int]
    self.z.zmq_send.argtypes = [ctypes.c_void_p, ctypes.c_void_p,
                                ctypes.c_size_t, ctypes.c_int]
    self.z.zmq_close.argtypes = [ctypes.c_void_p]
    self.z.zmq_ctx_term.argtypes = [ctypes.c_void_p]
    self.z.zmq_setsockopt.argtypes = [ctypes.c_void_p, ctypes.c_int,
                                      ctypes.c_void_p, ctypes.c_size_t]
    self.ctx = self.z.zmq_ctx_new()
    self.sock = self.z.zmq_socket(self.ctx, ZMQ_REP)
    zero = ctypes.c_int(0)
    self.z.zmq_setsockopt(self.sock, ZMQ_LINGER, ctypes.byref(zero), 4)
    assert self.z.zmq_bind(self.sock, f"ipc://{path}".encode()) == 0
    self.thread = threading.Thread(target=self._serve, args=(n, reply))
    self.thread.start()

  def _serve(self, n, reply):
    buf = ctypes.create_string_buffer(1 << 20)
    for _ in range(n):
      got = self.z.zmq_recv(self.sock, buf, len(buf), 0)
      if got < 0:
        return
      out = reply(buf.raw[:got])
      self.z.zmq_send(self.sock, out, len(out), 0)

  def close(self):
    self.thread.join(timeout=5)
    self.z.zmq_close(self.sock)
    self.z.zmq_ctx_term(self.ctx)

def test_a_request_and_its_reply(tmp_path):
  path = str(tmp_path / "s.sock")
  rep = Rep(path, 1, lambda b: json.dumps({"op": b[0],
                                           "body": b[1:].decode()}).encode())
  try:
    out = fdctl.FdClient(path).endpoint_attach("fabc", 300, zone="pods",
                                               addrs=["10.0.0.1"],
                                               mac="02:00:00:00:00:01")
  finally:
    rep.close()
  assert out["op"] == fdctl.OPS["endpoint_attach"]
  assert json.loads(out["body"]) == {"ifname": "fabc", "ident": 300,
                                     "zone": "pods", "addrs": ["10.0.0.1"],
                                     "mac": "02:00:00:00:00:01"}

def test_long_frames_and_many_requests(tmp_path):
  path = str(tmp_path / "s.sock")
  big = {"ops": [{"op": "add", "table": "ipcache",
                  "entries": [f"10.0.{i // 256}.{i % 256}/32=300"
                              for i in range(5000)]}]}
  rep = Rep(path, 11, lambda b: json.dumps({"n": len(b)}).encode())
  try:
    client = fdctl.FdClient(path)
    assert client.call("table_batch", big)["n"] > 100000
    for _ in range(10):
      assert client.status()["n"] == 1
  finally:
    rep.close()

def test_nobody_listening_is_unreachable(tmp_path):
  with pytest.raises(fdctl.FdUnreachable):
    fdctl.FdClient(str(tmp_path / "none.sock")).status()

def test_a_silent_peer_times_out(tmp_path):
  path = str(tmp_path / "s.sock")
  rep = Rep(path, 0, lambda b: b"")
  try:
    with pytest.raises(fdctl.FdUnreachable):
      fdctl.request(path, b"\x03", timeout=0.3)
  finally:
    rep.close()
    os.unlink(path)
