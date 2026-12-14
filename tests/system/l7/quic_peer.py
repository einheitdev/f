#!/usr/bin/env python3
"""A QUIC (HTTP/3) server and client for the Layer 7 gateway test.

`test_l7_gateway.py`'s `quic` scenario runs both in its namespaces,
under a Python that has aioquic (Debian's python3-aioquic, or a venv):

  quic_peer.py server <cert> <key> <log> <addr> [<addr> ...]
      Serves HTTP/3 on UDP 443 of each address. Every request gets 200
      and a body naming the ClientHello's server name, the QUIC version
      and the address the connection came from, and every ClientHello
      the server reads (one per connection, again after a Retry) is a
      JSON line in <log>. Prints
      "ready" once it listens.

  quic_peer.py server --retry ...
      The same, every connection sent a Retry first (RFC 9000 § 8.1).

  quic_peer.py client <addr> <sni> [--version 1|2] [--port N]
                      [--timeout S] [--count N] [--local-port N]
      Opens `count` connections one after another (default 1), each
      with an HTTP/3 GET of /, and prints one JSON line each: whether
      it got its answer, the body, and the handshake's and the
      request's times in milliseconds.

The certificate is not verified: the test is about which bytes cross
the box, not about trust.
"""

import argparse
import asyncio
import json
import sys
import time

from aioquic import tls
from aioquic.asyncio import connect, serve
from aioquic.asyncio.protocol import QuicConnectionProtocol
from aioquic.h3.connection import H3_ALPN, H3Connection
from aioquic.h3.events import DataReceived, HeadersReceived
from aioquic.quic.configuration import QuicConfiguration
from aioquic.quic.events import HandshakeCompleted
from aioquic.quic.packet import QuicProtocolVersion

PORT = 443
# The server name of each ClientHello read, by its random: what a
# connection's TLS context keeps of its hello (`client_random`).
NAMES = {}
VERSIONS = {"1": QuicProtocolVersion.VERSION_1,
            "2": QuicProtocolVersion.VERSION_2}


def record_hellos(log_path):
  """Wraps aioquic's ClientHello parser so each hello the server reads
  is logged with its server name: what reached the server, as it read
  it."""
  pull = tls.pull_client_hello

  def logged(buf):
    hello = pull(buf)
    NAMES[hello.random] = hello.server_name
    with open(log_path, "a", encoding="utf-8") as f:
      f.write(json.dumps({"sni": hello.server_name,
                          "ts": time.time()}) + "\n")
    return hello
  tls.pull_client_hello = logged


class Server(QuicConnectionProtocol):
  """Answers every HTTP/3 request with the name and version it saw."""

  def __init__(self, *args, **kwargs):
    super().__init__(*args, **kwargs)
    self._h3 = None
    self._sni = None

  def quic_event_received(self, event):
    if isinstance(event, HandshakeCompleted):
      self._h3 = H3Connection(self._quic)
      self._sni = NAMES.get(self._quic.tls.client_random)
    if self._h3 is None:
      return
    for ev in self._h3.handle_event(event):
      if isinstance(ev, HeadersReceived) and ev.stream_ended or isinstance(
          ev, DataReceived) and ev.stream_ended:
        self._answer(ev.stream_id)
      elif isinstance(ev, HeadersReceived):
        self._answer(ev.stream_id)

  def _answer(self, stream_id):
    # pylint: disable=protected-access
    version = self._quic._version
    # The address the connection came from: which uplink, translated
    # how, a connection crossed the box by.
    peer = self._quic._network_paths[0].addr[0]
    body = f"quic sni={self._sni} version={version:#x} peer={peer}\n".encode()
    self._h3.send_headers(stream_id, [(b":status", b"200"),
                                      (b"content-length",
                                       str(len(body)).encode())])
    self._h3.send_data(stream_id, body, end_stream=True)
    self.transmit()


async def run_server(args):
  record_hellos(args.log)
  cfg = QuicConfiguration(is_client=False, alpn_protocols=H3_ALPN,
                          supported_versions=[VERSIONS["1"], VERSIONS["2"]])
  cfg.load_cert_chain(args.cert, args.key)
  for addr in args.addrs:
    await serve(addr, PORT, configuration=cfg, create_protocol=Server,
                retry=args.retry)
  print("ready", flush=True)
  await asyncio.Event().wait()


class Client(QuicConnectionProtocol):
  """One GET of / over HTTP/3."""

  def __init__(self, *args, **kwargs):
    super().__init__(*args, **kwargs)
    self._h3 = H3Connection(self._quic)
    self._done = asyncio.get_running_loop().create_future()
    self._body = b""

  def quic_event_received(self, event):
    for ev in self._h3.handle_event(event):
      if isinstance(ev, DataReceived):
        self._body += ev.data
        if ev.stream_ended and not self._done.done():
          self._done.set_result(self._body)

  async def get(self, host):
    sid = self._quic.get_next_available_stream_id()
    self._h3.send_headers(sid, [(b":method", b"GET"), (b":scheme", b"https"),
                                (b":authority", host.encode()),
                                (b":path", b"/")], end_stream=True)
    self.transmit()
    return await self._done


async def one_client(args):
  cfg = QuicConfiguration(is_client=True, alpn_protocols=H3_ALPN,
                          server_name=args.sni, verify_mode=0)
  version = VERSIONS[args.version]
  cfg.supported_versions = [version]
  cfg.original_version = version
  t0 = time.monotonic()
  out = {"ok": False, "sni": args.sni, "version": args.version}
  try:
    async with connect(args.addr, args.port, configuration=cfg,
                       create_protocol=Client, wait_connected=True,
                       local_port=args.local_port) as client:
      t1 = time.monotonic()
      out["handshake_ms"] = round((t1 - t0) * 1000, 3)
      body = await client.get(args.sni)
      out["total_ms"] = round((time.monotonic() - t0) * 1000, 3)
      out["body"] = body.decode("utf-8", "replace")
      out["ok"] = True
  except Exception as e:  # pylint: disable=broad-except
    out["error"] = type(e).__name__
  out.setdefault("total_ms", round((time.monotonic() - t0) * 1000, 3))
  return out


async def run_client(args):
  for _ in range(args.count):
    try:
      out = await asyncio.wait_for(one_client(args), args.timeout)
    except asyncio.TimeoutError:
      out = {"ok": False, "sni": args.sni, "error": "timeout",
             "total_ms": args.timeout * 1000}
    print(json.dumps(out), flush=True)


def main():
  """Runs the server or the client."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  sub = ap.add_subparsers(dest="cmd", required=True)
  s = sub.add_parser("server")
  s.add_argument("cert")
  s.add_argument("key")
  s.add_argument("log")
  s.add_argument("addrs", nargs="+")
  s.add_argument("--retry", action="store_true")
  c = sub.add_parser("client")
  c.add_argument("addr")
  c.add_argument("sni")
  c.add_argument("--version", default="1", choices=sorted(VERSIONS))
  c.add_argument("--port", type=int, default=PORT)
  c.add_argument("--timeout", type=float, default=5.0)
  c.add_argument("--count", type=int, default=1)
  c.add_argument("--local-port", type=int, default=0,
                 help="the client's UDP port (0: any)")
  args = ap.parse_args()
  if args.cmd == "server":
    asyncio.run(run_server(args))
  else:
    asyncio.run(run_client(args))
  return 0


if __name__ == "__main__":
  sys.exit(main())
