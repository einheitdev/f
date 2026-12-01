"""kube-proxy's node health endpoint, for a cluster that has no kube-proxy.

A cloud load balancer in front of a LoadBalancer Service with
`externalTrafficPolicy: Cluster` asks every node whether its service
proxy is healthy, and that question is put to kube-proxy's healthz
server: HTTP `/healthz` on port 10256 (Google Cloud's controller makes
the health check `k8s-<cluster>-node`, port 10256, path /healthz, for
every such Service). With kube-proxy removed nothing answers it, every
node fails the check, and the load balancer is left with no healthy
backend.

With `proxy-healthz: "10256"` in f-cni-config (`--proxy-healthz-port`)
f-agent answers it in kube-proxy's place, with kube-proxy's answers
(pkg/proxy/healthcheck/proxy_health.go):

  * `/healthz`: 200 when the agent's last pass reached `fd` no longer
    ago than the staleness bound, else 503; 503 too while the node is
    marked for removal by the cluster autoscaler (the
    `ToBeDeletedByClusterAutoscaler` taint), so a load balancer drains
    it first. The body is kube-proxy's JSON: `lastUpdated`,
    `currentTime`, `nodeName`, `nodeHealthy`, `nodeEligible`.
  * `/livez`: the same without the node's eligibility.

Off by default: where kube-proxy runs it owns the port. A port another
process holds is logged once and asked for again later, so the agent
takes over when kube-proxy goes.
"""

import datetime
import http.server
import json
import logging
import socket
import threading
import time

LOG = logging.getLogger("f-agent.proxyhealth")

# kube-proxy's --healthz-bind-address port.
KUBE_PROXY_PORT = 10256

# The cluster autoscaler's taint on a node it is about to remove.
TO_BE_DELETED = "ToBeDeletedByClusterAutoscaler"

def _stamp(t):
  """`t` (seconds since the epoch) as Go's JSON time: RFC 3339 in UTC."""
  return datetime.datetime.fromtimestamp(
    t, datetime.timezone.utc).isoformat().replace("+00:00", "Z")

class State:
  """What the endpoint answers from: when the agent last reached `fd`,
  and whether the node may take traffic."""

  def __init__(self, node_name, stale=60.0, clock=time.time):
    self.node_name = node_name
    self.stale = stale
    self.clock = clock
    self._lock = threading.Lock()
    self._last = None
    self._eligible = True

  def ok(self):
    """The agent's pass reached fd."""
    with self._lock:
      self._last = self.clock()

  def node_taints(self, taint_keys):
    """The node's taint keys, as the informer saw them."""
    with self._lock:
      self._eligible = TO_BE_DELETED not in taint_keys

  def answer(self, path):
    """(status, body bytes) for a GET of `path`."""
    now = self.clock()
    with self._lock:
      last, eligible = self._last, self._eligible
    healthy = last is not None and now - last <= self.stale
    doc = {"lastUpdated": _stamp(last if last is not None else 0),
           "currentTime": _stamp(now), "nodeName": self.node_name,
           "nodeHealthy": healthy}
    if path.split("?")[0] == "/livez":
      return (200 if healthy else 503), json.dumps(doc).encode()
    doc["nodeEligible"] = eligible
    return ((200 if healthy and eligible else 503),
            json.dumps(doc).encode())

class _Handler(http.server.BaseHTTPRequestHandler):
  """Answers /healthz and /livez from the server's state."""

  server_version = "f-agent"
  protocol_version = "HTTP/1.1"

  def do_GET(self):  # noqa: N802 - the stdlib's name
    """Write the status, the headers and the body."""
    status, data = self.server.state.answer(self.path)
    self.send_response(status)
    self.send_header("Content-Type", "application/json")
    self.send_header("X-Content-Type-Options", "nosniff")
    self.send_header("Content-Length", str(len(data)))
    self.end_headers()
    self.wfile.write(data)

  def log_message(self, fmt, *args):
    """Quiet: a load balancer asks every few seconds."""
    LOG.debug("proxy healthz: " + fmt, *args)

class _Server(http.server.ThreadingHTTPServer):
  """On every IPv4 address, and IPv6 where the host has it."""

  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, port, state, address_family):
    self.address_family = address_family
    self.state = state
    host = "::" if address_family == socket.AF_INET6 else "0.0.0.0"
    super().__init__((host, port), _Handler)

  def server_bind(self):
    """Take IPv4 too on an IPv6 socket."""
    if self.address_family == socket.AF_INET6:
      self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    super().server_bind()

def _family():
  """AF_INET6 when this host can open a dual-stack socket."""
  try:
    s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
  except OSError:
    return socket.AF_INET
  s.close()
  return socket.AF_INET6

class Endpoint:
  """The server, started in the background: it keeps asking for a port
  another process holds (kube-proxy, until it is removed)."""

  def __init__(self, port, state, make_server=None, retry=30.0):
    self.port = port
    self.state = state
    self.retry = retry
    self._make = make_server or (
      lambda p, s: _Server(p, s, _family()))
    self._stop = threading.Event()
    self._server = None
    self._thread = None
    self._said = False

  def bind(self):
    """Try once: True when serving. Says why not the first time only."""
    try:
      self._server = self._make(self.port, self.state)
    except OSError as exc:
      if not self._said:
        LOG.warning("proxy healthz: cannot listen on port %d (%s); is "
                    "kube-proxy still running? Asking again every %.0f s",
                    self.port, exc, self.retry)
        self._said = True
      return False
    threading.Thread(target=self._server.serve_forever,
                     name="proxy-healthz", daemon=True).start()
    LOG.info("proxy healthz: answering kube-proxy's /healthz on port %d",
             self.port)
    return True

  def start(self):
    """Serve, now or as soon as the port is free."""
    def loop():
      while not self._stop.is_set() and not self.bind():
        self._stop.wait(self.retry)
    self._thread = threading.Thread(target=loop, name="proxy-healthz-bind",
                                    daemon=True)
    self._thread.start()

  def close(self):
    """Stop serving."""
    self._stop.set()
    if self._server is not None:
      self._server.shutdown()
      self._server.server_close()
