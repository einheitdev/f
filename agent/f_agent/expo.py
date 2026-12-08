"""The Prometheus exposition format, and a small server for it.

Shared by f's two exporters: f-agent on a Kubernetes node
(`f_agent.metrics`) and f-metrics on an appliance or a host firewall
(`f_agent.appliance`). Each has its own catalogue (name -> type, help);
the renderer refuses a sample whose name is not in the catalogue it is
given, so no metric exists without its help text and its type.

The text is the exposition format 0.0.4: a `# HELP` and a `# TYPE` per
family, one sample per line, label values escaped.
"""

import base64
import hashlib
import hmac
import http.server
import logging
import math
import os
import re
import socket
import ssl
import threading

LOG = logging.getLogger("f-agent")

COUNTER = "counter"
GAUGE = "gauge"

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"

_NAME = re.compile(r"^[a-zA-Z_:][a-zA-Z0-9_:]*$")
_LABEL = re.compile(r"^[a-zA-Z_][a-zA-Z0-9_]*$")

def escape_label(value):
  """A label value as the exposition format quotes it."""
  return (str(value).replace("\\", "\\\\").replace("\"", "\\\"")
          .replace("\n", "\\n"))

def escape_help(text):
  """HELP text as the exposition format writes it."""
  return text.replace("\\", "\\\\").replace("\n", "\\n")

def format_value(value):
  """A sample value: integers as integers, the rest as Go reads them."""
  if isinstance(value, bool):
    return "1" if value else "0"
  if isinstance(value, int):
    return str(value)
  v = float(value)
  if math.isnan(v):
    return "NaN"
  if math.isinf(v):
    return "+Inf" if v > 0 else "-Inf"
  if v == int(v) and abs(v) < 1e15:
    return str(int(v))
  return repr(v)

class Sample:
  """One series' value: a name of a catalogue, its labels, a number."""

  __slots__ = ("name", "labels", "value")

  def __init__(self, name, value, **labels):
    self.name = name
    self.value = value
    self.labels = labels

  def __repr__(self):
    return f"Sample({self.name}, {self.labels}, {self.value})"

def render(samples, catalogue):
  """The exposition text for `samples`, in catalogue order.

  Raises ValueError for a name not in the catalogue, a malformed name
  or label, or two samples of one series.
  """
  by_name = {}
  for s in samples:
    if s.name not in catalogue:
      raise ValueError(f"metric {s.name!r} is not in the catalogue")
    by_name.setdefault(s.name, []).append(s)
  out = []
  for name, (kind, help_text) in catalogue.items():
    rows = by_name.get(name)
    if not rows:
      continue
    if not _NAME.match(name):
      raise ValueError(f"metric name {name!r} is not valid")
    out.append(f"# HELP {name} {escape_help(help_text)}")
    out.append(f"# TYPE {name} {kind}")
    seen = set()
    for s in rows:
      key = tuple(sorted(s.labels.items()))
      if key in seen:
        raise ValueError(f"{name}{dict(key)} appears twice")
      seen.add(key)
      for label in s.labels:
        if not _LABEL.match(label) or label.startswith("__"):
          raise ValueError(f"label name {label!r} of {name} is not valid")
      if s.labels:
        inner = ",".join(f'{k}="{escape_label(v)}"'
                         for k, v in sorted(s.labels.items()))
        out.append(f"{name}{{{inner}}} {format_value(s.value)}")
      else:
        out.append(f"{name} {format_value(s.value)}")
  return "\n".join(out) + "\n" if out else ""

def num(v):
  """`v` when it is a number (not a bool), else 0."""
  return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0

# -- a process, from /proc ---------------------------------------------------

def parse_stat(text, ticks, page, btime):
  """{cpu, rss, vsize, start} of /proc/<pid>/stat's `text`, with `ticks`
  clock ticks a second, `page`-byte pages and boot time `btime`; {} when
  it is not a stat line."""
  # The command name is in parentheses and may hold spaces or ')'.
  _head, sep, rest = text.rpartition(")")
  fields = rest.split()
  if not sep or len(fields) < 22:
    return {}
  # fields[0] is proc(5)'s field 3: field N is fields[N - 3].
  f = lambda n: float(fields[n - 3])  # noqa: E731 - a local shorthand
  return {"cpu": (f(14) + f(15)) / ticks, "rss": f(24) * page,
          "vsize": f(23), "start": btime + f(22) / ticks if btime else 0}

def read_text(path):
  """A file's text."""
  with open(path, encoding="utf-8") as fh:
    return fh.read()

def boot_time(proc="/proc", read=read_text):
  """The kernel's boot time (btime), 0.0 when it cannot be read."""
  try:
    return next((float(line.split()[1]) for line in
                 read(f"{proc}/stat").splitlines()
                 if line.startswith("btime ")), 0.0)
  except (OSError, ValueError):
    return 0.0

def process_stats(pid, proc="/proc", read=read_text, listdir=os.listdir):
  """{cpu, rss, vsize, start, fds?, max_fds?} of process `pid` (a number
  or "self"); {} when /proc cannot be read for it."""
  try:
    stat = parse_stat(read(f"{proc}/{pid}/stat"), os.sysconf("SC_CLK_TCK"),
                      os.sysconf("SC_PAGE_SIZE"), boot_time(proc, read))
  except (OSError, ValueError):
    return {}
  if not stat:
    return {}
  try:
    stat["fds"] = len(listdir(f"{proc}/{pid}/fd"))
  except OSError:
    pass
  try:
    for line in read(f"{proc}/{pid}/limits").splitlines():
      if line.startswith("Max open files"):
        soft = line.split()[3]
        if soft.isdigit():
          stat["max_fds"] = int(soft)
  except OSError:
    pass
  return stat

def process_samples(proc="/proc", read=read_text, listdir=os.listdir):
  """The standard process_* series for this process; [] where /proc
  cannot be read."""
  stat = process_stats("self", proc, read, listdir)
  if not stat:
    return []
  out = [Sample("process_cpu_seconds_total", stat["cpu"]),
         Sample("process_resident_memory_bytes", stat["rss"]),
         Sample("process_virtual_memory_bytes", stat["vsize"]),
         Sample("process_start_time_seconds", stat["start"])]
  if "fds" in stat:
    out.append(Sample("process_open_fds", stat["fds"]))
  if "max_fds" in stat:
    out.append(Sample("process_max_fds", stat["max_fds"]))
  return out

# -- basic auth ---------------------------------------------------------------

# The one hash a credentials file holds: PBKDF2-HMAC-SHA256, salted,
# written `pbkdf2-sha256$<iterations>$<salt b64>$<hash b64>`.
PBKDF2_ITERATIONS = 200_000

def hash_password(password, salt=None, iterations=PBKDF2_ITERATIONS):
  """`password` hashed for a credentials file."""
  salt = os.urandom(16) if salt is None else salt
  digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt,
                               iterations)
  return "pbkdf2-sha256${}${}${}".format(
    iterations, base64.b64encode(salt).decode(),
    base64.b64encode(digest).decode())

def check_password(password, stored):
  """True when `password` is the one `stored` was made from."""
  try:
    scheme, iterations, salt, digest = stored.split("$")
    if scheme != "pbkdf2-sha256":
      return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode(),
                              base64.b64decode(salt), int(iterations))
    return hmac.compare_digest(got, base64.b64decode(digest))
  except (ValueError, TypeError):
    return False

def parse_credentials(text):
  """{user: hash} of a credentials file: `user:hash` lines, `#`
  comments."""
  out = {}
  for line in text.splitlines():
    line = line.strip()
    if not line or line.startswith("#") or ":" not in line:
      continue
    user, _, stored = line.partition(":")
    out[user.strip()] = stored.strip()
  return out

class BasicAuth:
  """HTTP basic auth against a credentials file, read at every check
  (so a changed password counts at once) and cached by mtime."""

  def __init__(self, path, read=read_text, stat=os.stat):
    self.path = path
    self._read = read
    self._stat = stat
    self._stamp = None
    self._users = {}
    # A verified header is remembered: Prometheus sends the same one
    # every scrape and PBKDF2 is slow on purpose.
    self._ok = set()

  def _load(self):
    try:
      st = self._stat(self.path)
      stamp = (st.st_mtime_ns, st.st_size)
    except OSError:
      stamp = None
    if stamp != self._stamp:
      self._stamp = stamp
      self._ok = set()
      try:
        self._users = parse_credentials(self._read(self.path))
      except OSError:
        self._users = {}
    return self._users

  def allows(self, header):
    """True when `header` (an Authorization header, or None) names a
    user of the file with its password."""
    users = self._load()
    if not users or not header or not header.startswith("Basic "):
      return False
    if header in self._ok:
      return True
    try:
      user, _, password = base64.b64decode(
        header[6:].strip()).decode().partition(":")
    except (ValueError, UnicodeDecodeError):
      return False
    stored = users.get(user)
    if stored is None or not check_password(password, stored):
      return False
    if len(self._ok) < 64:
      self._ok.add(header)
    return True

# -- the server ---------------------------------------------------------------

class _Handler(http.server.BaseHTTPRequestHandler):
  """GET on the server's routes; anything else is a 404 with a pointer."""

  server_version = "f"
  protocol_version = "HTTP/1.1"

  def _send(self, code, body, ctype, extra=()):
    data = body.encode()
    self.send_response(code)
    self.send_header("Content-Type", ctype)
    self.send_header("Content-Length", str(len(data)))
    for k, v in extra:
      self.send_header(k, v)
    self.end_headers()
    if self.command != "HEAD":
      self.wfile.write(data)

  def do_GET(self):  # noqa: N802 - the stdlib's name
    """Answer one path of the server's routes."""
    auth = self.server.auth
    if auth is not None and not auth.allows(
        self.headers.get("Authorization")):
      self._send(401, "authentication required\n",
                 "text/plain; charset=utf-8",
                 (("WWW-Authenticate", 'Basic realm="f metrics"'),))
      return
    path = self.path.split("?", 1)[0]
    route = self.server.routes.get(path)
    if route is None:
      self._send(404, self.server.name + " serves " + ", ".join(
        sorted(self.server.routes)) + "\n", "text/plain; charset=utf-8")
      return
    try:
      code, body, ctype = route(self.path)
    except Exception as exc:  # noqa: BLE001 - a scrape must get an answer
      LOG.warning("metrics: %s failed: %s", path, exc)
      self._send(500, f"{exc}\n", "text/plain; charset=utf-8")
      return
    self._send(code, body, ctype)

  do_HEAD = do_GET  # noqa: N815 - the stdlib's name

  def log_message(self, fmt, *args):
    """Quiet: Prometheus asks every few seconds."""
    LOG.debug("metrics: " + fmt, *args)

class Server(http.server.ThreadingHTTPServer):
  """A threading HTTP server over `routes`, with optional basic auth
  (`auth`, a BasicAuth) and TLS (`tls`, a (certificate, key) pair)."""

  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, address, routes, auth=None, tls=None, name="f"):
    host, _port = address
    if ":" in host:
      self.address_family = socket.AF_INET6
    self.routes = routes
    self.auth = auth
    self.name = name
    super().__init__(address, _Handler)
    if tls:
      ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
      ctx.minimum_version = ssl.TLSVersion.TLSv1_2
      ctx.load_cert_chain(tls[0], tls[1])
      self.socket = ctx.wrap_socket(self.socket, server_side=True)

  def server_bind(self):
    """Take IPv4 too on an IPv6 wildcard socket."""
    if self.address_family == socket.AF_INET6:
      self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    super().server_bind()

def wildcard():
  """`::` where IPv6 sockets exist, else `0.0.0.0`."""
  try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  except OSError:
    return "0.0.0.0"
  s.close()
  return "::"

class Endpoint:
  """A server on a thread: start(host, port), close()."""

  def __init__(self, routes, auth=None, tls=None, name="f"):
    self.routes = routes
    self.auth = auth
    self.tls = tls
    self.name = name
    self._server = None
    self._thread = None

  def start(self, port, host=None):
    """Listen on `host` (every address when None) and `port`; the port
    bound."""
    self._server = Server((host or wildcard(), port), self.routes,
                          self.auth, self.tls, self.name)
    self._thread = threading.Thread(target=self._server.serve_forever,
                                    name="metrics", daemon=True)
    self._thread.start()
    LOG.info("metrics: serving %s on %s port %d", ", ".join(
      sorted(self.routes)), host or "every address",
      self._server.server_address[1])
    return self._server.server_address[1]

  def close(self):
    """Stop serving."""
    if self._server is not None:
      self._server.shutdown()
      self._server.server_close()
      self._thread.join(timeout=5)
      self._server = None
