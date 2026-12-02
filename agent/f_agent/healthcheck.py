"""Health-check node ports: what a cloud load balancer asks each node.

A LoadBalancer Service with `externalTrafficPolicy: Local` has a
`healthCheckNodePort`. The load balancer sends HTTP to that port on
every node and sends the Service's traffic only to the nodes that answer
200: a node with no local endpoint would otherwise receive traffic it
can only drop (services.py: the wire reaches this node's backends
only). kube-proxy serves it; without kube-proxy, f-agent does, on the
host network it already runs on.

The answer is kube-proxy's, byte for byte in its body
(pkg/proxy/healthcheck/service_health.go): 200 when this node has a
ready local endpoint of the Service and the proxy is healthy, 503
otherwise -- terminating endpoints do not count, so a node whose last
pod is shutting down is drained before it goes -- with the headers
`Content-Type: application/json`, `X-Content-Type-Options: nosniff` and
`X-Load-Balancing-Endpoint-Weight: <count>`, and the body

    {
    \t"service": {
    \t\t"namespace": "<ns>",
    \t\t"name": "<name>"
    \t},
    \t"localEndpoints": <count>,
    \t"serviceProxyHealthy": <true|false>
    }

"healthy" is the agent's: its last pass reached `fd`. Any path is
answered, as kube-proxy's handler is mounted at `/`.

Nothing of f's translates or polices these: the port is no frontend
(services.py writes none for it), the uplink's rules allow, and the
masquerade's ports are 61440-65535, far above every node port.
"""

import dataclasses
import http.server
import json
import logging
import socket
import threading

from f_agent import services as svcs

LOG = logging.getLogger("f-agent.healthcheck")

@dataclasses.dataclass(frozen=True)
class Check:
  """What one port answers: the Service it is for, and how many ready
  endpoints of it this node has."""
  namespace: str
  name: str
  endpoints: int

def body(check, healthy):
  """kube-proxy's body for `check`, as bytes."""
  return (
    "{\n"
    "\t\"service\": {\n"
    f"\t\t\"namespace\": {json.dumps(check.namespace)},\n"
    f"\t\t\"name\": {json.dumps(check.name)}\n"
    "\t},\n"
    f"\t\"localEndpoints\": {check.endpoints},\n"
    f"\t\"serviceProxyHealthy\": {'true' if healthy else 'false'}\n"
    "}").encode()

def status(check, healthy):
  """200 with a local ready endpoint and a healthy proxy, else 503."""
  return 200 if check.endpoints > 0 and healthy else 503

def _local_ready(cluster, svc, node_name, index=None):
  """The distinct ready endpoints of `svc` on `node_name`, counted in
  the Service's first family (its first ClusterIP's). `index` is
  services.slice_index(cluster), when the caller has it."""
  family = 4 if svc.cluster_ips or not svc.cluster_ips6 else 6
  if index is None:
    index = svcs.slice_index(cluster)
  seen = set()
  for sl in index.get((svc.namespace, svc.name), ()):
    if getattr(sl, "family", 4) != family:
      continue
    for ep in sl.endpoints:
      if ep.node == node_name and ep.ready:
        seen.add(ep.address)
  return len(seen)

def desired(cluster, node_name, index=None):
  """{port: Check}: every health-check node port this node answers.
  `index` is services.slice_index(cluster), when the caller has it."""
  out = {}
  wanted = [svc for svc in cluster.services.values()
            if svc.proxied and svc.type == "LoadBalancer"
            and svc.local_only and getattr(svc, "health_check_node_port", 0)]
  if wanted and index is None:
    index = svcs.slice_index(cluster)
  for svc in sorted(wanted, key=lambda s: s.key):
    port = svc.health_check_node_port
    if port in out:
      LOG.warning("health check: port %d is claimed by %s/%s and %s; "
                  "answering for the first", port, out[port].namespace,
                  out[port].name, svc.key)
      continue
    out[port] = Check(svc.namespace, svc.name,
                      _local_ready(cluster, svc, node_name, index))
  return out

class _Handler(http.server.BaseHTTPRequestHandler):
  """Answers every path with the server's check."""

  server_version = "f-agent"
  protocol_version = "HTTP/1.1"

  def do_GET(self):  # noqa: N802 - the stdlib's name
    """Write the status, the headers and the body."""
    check, healthy = self.server.answer()
    data = body(check, healthy)
    self.send_response(status(check, healthy))
    self.send_header("Content-Type", "application/json")
    self.send_header("X-Content-Type-Options", "nosniff")
    self.send_header("X-Load-Balancing-Endpoint-Weight",
                     str(check.endpoints))
    self.send_header("Content-Length", str(len(data)))
    self.end_headers()
    self.wfile.write(data)

  def do_HEAD(self):  # noqa: N802 - the stdlib's name
    """The status and headers of a GET, no body."""
    check, healthy = self.server.answer()
    self.send_response(status(check, healthy))
    self.send_header("Content-Type", "application/json")
    self.end_headers()

  def log_message(self, fmt, *args):
    """Quiet: a load balancer asks every few seconds."""
    LOG.debug("health check %s: " + fmt, self.server.port, *args)

class _Server(http.server.ThreadingHTTPServer):
  """One port's server: on every address of both families when the node
  has IPv6, else on every IPv4 address."""

  daemon_threads = True
  allow_reuse_address = True

  def __init__(self, port, answer, address_family):
    self.address_family = address_family
    self.port = port
    self.answer = answer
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

class HealthChecks:
  """The node's health-check servers: one per port, started when a
  Service asks for one, stopped when it no longer does, answering from
  what the last `update` said."""

  def __init__(self, make_server=None):
    self._make = make_server or (
      lambda port, answer: _Server(port, answer, _family()))
    self._lock = threading.Lock()
    self._checks = {}
    self._healthy = False
    # port -> (server, its thread).
    self._servers = {}
    # Ports another process holds (kube-proxy, where it still runs and
    # bound first), said once each rather than at every update.
    self._refused = set()

  def ports(self):
    """The ports being served now."""
    return sorted(self._servers)

  def checks(self):
    """What the last update asked to be served: {port: Check}."""
    with self._lock:
      return dict(self._checks)

  def _answer_for(self, port):
    def answer():
      with self._lock:
        return self._checks[port], self._healthy
    return answer

  def update(self, checks, healthy):
    """Serve exactly `checks` ({port: Check}); `healthy` is the proxy's
    state, which every answer carries. A port that cannot be bound is
    logged and tried again at the next update."""
    with self._lock:
      self._checks = dict(checks)
      self._healthy = bool(healthy)
    for port in sorted(set(self._servers) - set(checks)):
      self._stop(port)
    for port in sorted(set(checks) - set(self._servers)):
      try:
        server = self._make(port, self._answer_for(port))
      except OSError as exc:
        if port not in self._refused:
          self._refused.add(port)
          LOG.warning("health check: cannot listen on port %d for %s/%s: "
                      "%s (kube-proxy, where it runs, serves the same "
                      "answer); trying again at each pass", port,
                      checks[port].namespace, checks[port].name, exc)
        continue
      self._refused.discard(port)
      thread = threading.Thread(target=server.serve_forever,
                                name=f"healthcheck-{port}", daemon=True)
      thread.start()
      self._servers[port] = (server, thread)
      LOG.info("health check: serving %s/%s on port %d",
               checks[port].namespace, checks[port].name, port)

  def _stop(self, port):
    server, thread = self._servers.pop(port)
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)
    LOG.info("health check: port %d closed", port)

  def close(self):
    """Stop every server."""
    for port in sorted(self._servers):
      self._stop(port)
