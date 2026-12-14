#!/usr/bin/env python3
"""Captures real QUIC clients' first Initials for f-l7's seed corpus.

Run inside a network namespace of its own, never on the host's:

  unshare -rn python3 tests/fuzz/capture_quic.py --out <dir> \
      [--python <a python with aioquic>]

It brings up loopback in that namespace, listens on UDP 127.0.0.1:8443
and [::1]:8443, runs every QUIC client it finds installed (curl with
HTTP/3, Chromium and Chrome forced to QUIC, OpenSSL's s_client -quic,
aioquic's client for QUIC v1 and v2) against a name that resolves
there, and writes every datagram each connection sends while it waits
for an answer (its first Initials and their retransmissions) to
`<dir>/quic/<client>-<n>.bin`. Nothing answers: each client gives up,
which is all a capture needs. No external network is used, and nothing
outside the namespace is touched.

A file is the input of `fuzz_l7_quic`: a mode byte, 0 (datagrams as
they came), then the datagrams in arrival order, each behind its
length as a 2-byte big-endian number. Beside each, `<client>-<n>-
plain.bin` is the same in mode 1: the plaintext frames of each Initial,
which the target seals again, so the fuzzer mutates what lies under
the packet protection (fwl/fwl/l7_quic.py opens them).
"""

import argparse
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time

PORT = 8443
CLIENT_TIMEOUT = 20
# A client's own retransmissions come within this after its first.
LINGER = 3.0

AIOQUIC_CLIENT = """
import asyncio, sys
from aioquic.asyncio import connect
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.packet import QuicProtocolVersion

async def main():
  cfg = QuicConfiguration(is_client=True, alpn_protocols=["h3"],
                          server_name=sys.argv[2], verify_mode=0)
  if sys.argv[3] == "v2":
    cfg.supported_versions = [QuicProtocolVersion.VERSION_2,
                              QuicProtocolVersion.VERSION_1]
    cfg.original_version = QuicProtocolVersion.VERSION_2
  try:
    async with connect(sys.argv[1], %d, configuration=cfg,
                       wait_connected=True):
      pass
  except Exception:
    pass

try:
  asyncio.run(asyncio.wait_for(main(), 3))
except Exception:
  pass
""" % PORT

def frame(datagrams, mode=0):
  """A fuzz input: the mode byte, then the datagrams, each behind its
  2-byte length."""
  return bytes([mode]) + b"".join(len(d).to_bytes(2, "big") + d
                                  for d in datagrams)

def plaintexts(datagrams):
  """The frames of each datagram's first packet that is an Initial of
  version 1 or 2 and opens with its own DCID's keys."""
  sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]
                         / "fwl"))
  from fwl import l7_quic  # pylint: disable=import-outside-toplevel
  out = []
  for d in datagrams:
    try:
      h = l7_quic.read_header(d)
      if h.type == l7_quic.INITIAL:
        out.append(l7_quic.open_initial(
          d, h, l7_quic.initial_keys(h.version, h.dcid)))
    except l7_quic.QuicError:
      continue
  return out

class Capture:
  """Listens on both families; keeps each client tuple's datagrams
  under the label of the client running."""

  def __init__(self, out):
    self.out = pathlib.Path(out)
    self.label = "unknown"
    self.flows = {}
    self.lock = threading.Lock()
    self.sockets = []
    for family, addr in ((socket.AF_INET, "127.0.0.1"),
                         (socket.AF_INET6, "::1")):
      s = socket.socket(family, socket.SOCK_DGRAM)
      s.bind((addr, PORT))
      self.sockets.append(s)

  def start(self):
    """Receives in the background."""
    for s in self.sockets:
      threading.Thread(target=self._recv, args=(s,), daemon=True).start()

  def _recv(self, s):
    while True:
      data, peer = s.recvfrom(65535)
      with self.lock:
        self.flows.setdefault((self.label, peer[:2]), []).append(data)

  def save(self):
    """Writes every flow captured; returns the counts by label."""
    counts = {}
    d = self.out / "quic"
    d.mkdir(parents=True, exist_ok=True)
    with self.lock:
      for (label, _), datagrams in self.flows.items():
        counts[label] = counts.get(label, 0) + 1
        n = counts[label]
        (d / f"{label}-{n}.bin").write_bytes(frame(datagrams))
        (d / f"{label}-{n}-plain.bin").write_bytes(
          frame(plaintexts(datagrams), mode=1))
    return counts

def loopback_up():
  """Loopback is down in a new namespace."""
  subprocess.run(["ip", "link", "set", "lo", "up"], check=True)

def clients(work, python):
  """(label, argv) for every client found."""
  out = []
  if shutil.which("curl"):
    base = ["curl", "-sk", "--http3-only", "--max-time", "3", "-o",
            os.devnull]

    def url(name):
      return ["--resolve", f"{name}:{PORT}:127.0.0.1",
              f"https://{name}:{PORT}/"]
    out.append(("curl-openssl-h3", base + url("curl.example.test")))
    out.append(("curl-openssl-h3-x25519",
                base + ["--curves", "X25519"] + url("curl.example.test")))
    out.append(("curl-openssl-h3-v6",
                base + ["--resolve", f"curl6.example.test:{PORT}:[::1]",
                        f"https://curl6.example.test:{PORT}/"]))
  if shutil.which("openssl"):
    out.append(("openssl-quic", [
      "timeout", "3", "openssl", "s_client", "-quic", "-alpn", "h3",
      "-connect", f"127.0.0.1:{PORT}", "-servername",
      "openssl.example.test"]))
  if python:
    script = work / "aioquic_client.py"
    script.write_text(AIOQUIC_CLIENT)
    for v in ("v1", "v2"):
      out.append((f"aioquic-{v}", [python, str(script), "127.0.0.1",
                                   "aioquic.example.test", v]))
  for exe, label in (("chromium", "chromium"), ("google-chrome", "chrome")):
    if not shutil.which(exe):
      continue
    name = f"{label}.example.test"
    out.append((f"{label}-h3", [
      exe, "--headless=new", "--no-sandbox", "--disable-gpu",
      "--no-first-run", f"--user-data-dir={work / (label + '-profile')}",
      "--host-resolver-rules=MAP *.example.test 127.0.0.1",
      "--enable-quic", f"--origin-to-force-quic-on={name}:{PORT}",
      "--timeout=4000", "--dump-dom", f"https://{name}:{PORT}/"]))
  return out

def main():
  """Runs every client once, then writes what was captured."""
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--out", required=True)
  parser.add_argument("--only", default="", help="comma-separated labels")
  parser.add_argument("--python", help="a python that has aioquic")
  args = parser.parse_args()
  loopback_up()
  cap = Capture(args.out)
  cap.start()
  only = {s for s in args.only.split(",") if s}
  with tempfile.TemporaryDirectory() as tmp:
    work = pathlib.Path(tmp)
    env = dict(os.environ, HOME=str(work))
    for label, argv in clients(work, args.python):
      if only and label not in only:
        continue
      cap.label = label
      try:
        subprocess.run(argv, env=env, timeout=CLIENT_TIMEOUT,
                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
      except subprocess.TimeoutExpired:
        pass
      except OSError as e:
        print(f"{label}: {e}", file=sys.stderr)
      time.sleep(LINGER)
  print(json.dumps(cap.save(), indent=1))

if __name__ == "__main__":
  main()
