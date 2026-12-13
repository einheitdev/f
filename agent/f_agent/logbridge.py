"""f-events: what f records but never logs, as log lines a collector can take.

fd keeps its drop events and flow records in rings it is asked for
(opcodes 29 and 30); dnsmasq keeps its leases in a file. None of them
is a log line, so none of them reaches the journal or a syslog
collector. f-events asks for them once a second and writes each as one
syslog line with an identifier of its stream, `f-drops`, `f-flows` and
`f-leases`, which is how the rsyslog drop-in f-confd writes selects
them for a collector (`logging.remote[].streams`,
src/sysconfig/rsyslog.cc).

Each stream is held to a rate (`rate` lines a second, twice that at
once): a flood of drops is counted, not written, and a line every ten
seconds says how many were left out. That is what keeps a scan from
filling the journal and the link to the collector; rsyslog's own queue
per collector is the second limit.

It runs only when a collector asks for one of these streams
(`f-events.service`, wanted by f-confd), as a user of its own in the
control group, like f-metrics.
"""

import argparse
import logging
import os
import socket
import sys
import time

from f_agent import appliance
from f_agent import expo
from f_agent import fdctl

LOG = logging.getLogger("f-events")

STREAMS = ("drops", "flows", "leases")
IDENT = {"drops": "f-drops", "flows": "f-flows", "leases": "f-leases"}
# syslog facility local0, severity info / notice.
FACILITY = 16
INFO = 6
NOTICE = 5

class Bucket:
  """A token bucket: `rate` a second, at most `burst` at once."""

  def __init__(self, rate, burst=None, clock=time.monotonic):
    self.rate = float(rate)
    self.burst = float(burst if burst is not None else 2 * rate)
    self.tokens = self.burst
    self._clock = clock
    self._last = clock()
    self.suppressed = 0

  def take(self):
    """True when a line may go now; else it is counted as suppressed."""
    now = self._clock()
    self.tokens = min(self.burst, self.tokens + (now - self._last) * self.rate)
    self._last = now
    if self.tokens >= 1:
      self.tokens -= 1
      return True
    self.suppressed += 1
    return False

  def drain_suppressed(self):
    """How many were left out since the last ask; resets the count."""
    n, self.suppressed = self.suppressed, 0
    return n

class SyslogSink:
  """Lines to the local syslog socket (journald's), one datagram each."""

  def __init__(self, path="/dev/log"):
    self.path = path
    self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
    self.pid = os.getpid()

  def write(self, ident, line, severity=INFO):
    """One line under `ident`."""
    data = f"<{FACILITY * 8 + severity}>{ident}[{self.pid}]: {line}"
    try:
      self.sock.sendto(data.encode("utf-8", "replace")[:8192], self.path)
    except OSError as exc:
      LOG.debug("f-events: %s", exc)

def drop_line(e):
  """One drop event as a line: key=value, the rule last."""
  ports = f"{e.get('src', '')}:{e.get('src_port', '')} -> " \
          f"{e.get('dst', '')}:{e.get('dst_port', '')}"
  return (f"drop zone={e.get('zone', '')} if={e.get('interface', '')} "
          f"proto={e.get('proto', '')} {ports} "
          f"flags={e.get('tcp_flags', '') or '-'} line={e.get('line', '')} "
          f"rule=\"{e.get('rule', '')}\"")

def flow_line(e):
  """One flow record as a line."""
  keys = ("zone", "proto", "src", "src_port", "dst", "dst_port", "packets",
          "bytes", "name", "rule")
  # `name` is f-l7's, on a flow it allowed by name (`l7_names = all`).
  return "flow " + " ".join(f"{k}={e[k]}" for k in keys
                            if k in e and (k != "name" or e[k]))

def lease_line(kind, mac, addr, expiry):
  """One lease change as a line."""
  return f"lease {kind} mac={mac} address={addr} expiry={expiry}"

class Bridge:
  """One pass a second over the streams it was given."""

  def __init__(self, fd, sink, streams, rate, lease_path="/var/lib/f/"
               "dnsmasq.leases", read=expo.read_text, clock=time.time,
               mono=time.monotonic):
    self.fd = fd
    self.sink = sink
    self.streams = [s for s in streams if s in STREAMS]
    self.buckets = {s: Bucket(rate, clock=mono) for s in self.streams}
    self.cursor = {"drops": None, "flows": None}
    self.lease_path = lease_path
    self._read = read
    self._clock = clock
    self._mono = mono
    self._leases = None
    self._said = mono()

  def _emit(self, stream, line):
    if self.buckets[stream].take():
      self.sink.write(IDENT[stream], line)

  def _ring(self, stream, op, fmt):
    since = self.cursor[stream]
    try:
      reply = self.fd.call(op, {"since": since or 0, "max": 4096},
                           timeout=5.0)
    except (fdctl.FdUnreachable, fdctl.FdProtocolError):
      return
    if not isinstance(reply, dict) or not reply.get("enabled"):
      return
    nxt = reply.get("next")
    if since is None:
      # The first ask only learns where the ring is: what came before
      # f-events started is not news.
      self.cursor[stream] = nxt
      return
    for e in reply.get("events") or []:
      self._emit(stream, fmt(e))
    if nxt is not None:
      self.cursor[stream] = nxt

  def _lease_pass(self):
    try:
      now_leases = appliance.parse_leases(self._read(self.lease_path))
    except OSError:
      return
    before, self._leases = self._leases, now_leases
    if before is None:
      return
    now = int(self._clock())
    for mac, (expiry, addr) in now_leases.items():
      old = before.get(mac)
      if old is None or old[1] != addr:
        self._emit("leases", lease_line("new", mac, addr, expiry))
      elif expiry > old[0]:
        self._emit("leases", lease_line("renewed", mac, addr, expiry))
    for mac, (expiry, addr) in before.items():
      if mac in now_leases:
        continue
      kind = "released" if expiry == 0 or expiry > now else "expired"
      self._emit("leases", lease_line(kind, mac, addr, expiry))

  def once(self):
    """One pass over every stream; a line about what was left out every
    ten seconds."""
    if "drops" in self.streams:
      self._ring("drops", "drops", drop_line)
    if "flows" in self.streams:
      self._ring("flows", "flows", flow_line)
    if "leases" in self.streams:
      self._lease_pass()
    if self._mono() - self._said >= 10:
      self._said = self._mono()
      for stream, bucket in self.buckets.items():
        n = bucket.drain_suppressed()
        if n:
          self.sink.write(IDENT[stream],
                          f"{n} {stream} lines left out in the last ten "
                          f"seconds: past {bucket.rate:g} a second",
                          NOTICE)

def read_settings(text):
  """{streams, rate} of the generated events.conf."""
  out = {"streams": [], "rate": 100}
  for line in text.splitlines():
    key, _, value = line.strip().partition("=")
    if key == "streams":
      out["streams"] = [s for s in value.split(",") if s]
    elif key == "rate" and value.isdigit():
      out["rate"] = int(value)
  return out

def main(argv=None):
  """f-events' entry point."""
  ap = argparse.ArgumentParser(prog="f-events", description=__doc__
                               .split("\n", 1)[0])
  ap.add_argument("--settings", default="/etc/f/generated/events.conf")
  ap.add_argument("--fd-socket", default="/run/f/control.sock")
  ap.add_argument("--leases", default="/var/lib/f/dnsmasq.leases")
  ap.add_argument("--syslog", default="/dev/log")
  args = ap.parse_args(argv)
  logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")
  try:
    settings = read_settings(expo.read_text(args.settings))
  except OSError as exc:
    LOG.error("f-events: %s: %s", args.settings, exc)
    return 1
  if not settings["streams"]:
    LOG.info("f-events: no collector asks for drops, flows or leases")
    return 0
  bridge = Bridge(fdctl.FdClient(args.fd_socket), SyslogSink(args.syslog),
                  settings["streams"], settings["rate"], args.leases)
  LOG.info("f-events: %s, at most %d lines a second each",
           ", ".join(bridge.streams), settings["rate"])
  while True:
    bridge.once()
    time.sleep(1)

if __name__ == "__main__":
  sys.exit(main())
