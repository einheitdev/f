"""The Kubernetes API, list and watch, with the standard library only.

An informer here is the client-go shape cut to what the agent needs:

  * **list** the collection (in pages), hand the whole set to the sink
    as one `sync`, and remember the list's resourceVersion;
  * **watch** from that version, handing each ADDED / MODIFIED /
    DELETED to the sink, following BOOKMARKs so the version stays fresh
    on a quiet collection;
  * a watch that ends (the server's timeoutSeconds, a dropped
    connection) is **resumed** from the last version seen;
  * a version the server no longer has -- `410 Gone`, as an HTTP status
    or as an ERROR event, or an expired `continue` token while listing
    -- is answered by a **re-list**, whose `sync` replaces everything
    the sink had, so a delete that happened while the watch was down is
    not missed.

An agent that restarts starts with a list, which is the resync: nothing
the previous process believed survives except what it wrote to `fd`,
and the reconciler diffs `fd` to the new state.
"""

import json
import logging
import os
import ssl
import threading
import time
import urllib.parse
import http.client

LOG = logging.getLogger("f-agent.kube")

SA_DIR = "/var/run/secrets/kubernetes.io/serviceaccount"

class ApiError(Exception):
  """A non-2xx answer from the API server."""

  def __init__(self, status, body=""):
    super().__init__(f"HTTP {status}: {body[:200]}")
    self.status = status
    self.body = body

class Gone(Exception):
  """The resourceVersion is too old: re-list."""

class Client:
  """HTTP(S) to one API server, with a bearer token."""

  def __init__(self, host, port, scheme="https", token=None, ca_file=None,
               timeout=30.0, token_file=None, fallbacks=()):
    self.host = host
    self.port = int(port)
    # Where to try when `host` does not answer, in order: (host, port).
    # The address that last answered is tried first.
    self.addrs = [(host, self.port)] + [(h, int(p)) for h, p in fallbacks]
    self._good = 0
    self.scheme = scheme
    self._token = token
    self._token_file = token_file
    self.timeout = timeout
    self._ssl = None
    if scheme == "https":
      self._ssl = ssl.create_default_context(cafile=ca_file)

  @classmethod
  def in_cluster(cls, host=None, port=None, fallbacks=(), timeout=30.0):
    """The pod's service account; host/port override the service env."""
    host = host or os.environ["KUBERNETES_SERVICE_HOST"]
    port = port or os.environ.get("KUBERNETES_SERVICE_PORT", "443")
    return cls(host, port, token_file=os.path.join(SA_DIR, "token"),
               ca_file=os.path.join(SA_DIR, "ca.crt"), fallbacks=fallbacks,
               timeout=timeout)

  def _headers(self):
    h = {"Accept": "application/json"}
    token = self._token
    if self._token_file:
      # Projected tokens rotate; read it per request.
      with open(self._token_file, encoding="utf-8") as fh:
        token = fh.read().strip()
    if token:
      h["Authorization"] = f"Bearer {token}"
    return h

  def _conn(self, timeout, host=None, port=None):
    host = host or self.host
    port = port or self.port
    if self.scheme == "https":
      return http.client.HTTPSConnection(host, port, timeout=timeout,
                                         context=self._ssl)
    return http.client.HTTPConnection(host, port, timeout=timeout)

  def _request(self, method, path, params=None, body=None, timeout=None,
               content_type="application/json"):
    url = path + ("?" + urllib.parse.urlencode(params) if params else "")
    headers = self._headers()
    data = None
    if body is not None:
      data = json.dumps(body).encode()
      headers["Content-Type"] = content_type
    order = [self._good] + [i for i in range(len(self.addrs))
                            if i != self._good]
    failed = None
    for i in order:
      host, port = self.addrs[i]
      conn = self._conn(timeout or self.timeout, host, port)
      try:
        conn.request(method, url, body=data, headers=headers)
        resp = conn.getresponse()
      except OSError as exc:
        conn.close()
        if len(self.addrs) > 1:
          LOG.warning("API at %s:%s: %s", host, port, exc)
        failed = exc
        continue
      if i != self._good:
        LOG.info("API: now reached at %s:%s", host, port)
        self._good = i
      return conn, resp
    raise failed

  def get(self, path, params=None):
    """GET a JSON document."""
    conn, resp = self._request("GET", path, params)
    try:
      raw = resp.read().decode()
      if resp.status == 410:
        raise Gone(raw[:200])
      if resp.status // 100 != 2:
        raise ApiError(resp.status, raw)
      return json.loads(raw)
    finally:
      conn.close()

  def send(self, method, path, body, content_type="application/json"):
    """POST / PUT / PATCH a JSON document (a PATCH names its kind in
    `content_type`); the answer. ApiError on non-2xx (409: somebody else
    changed it first)."""
    conn, resp = self._request(method, path, body=body,
                               content_type=content_type)
    try:
      raw = resp.read().decode()
      if resp.status // 100 != 2:
        raise ApiError(resp.status, raw)
      return json.loads(raw) if raw else {}
    finally:
      conn.close()

  def watch(self, path, params, read_timeout):
    """Yield watch events, one JSON object per line, until the stream ends.

    Raises Gone for a 410, as a status or as an ERROR event.
    """
    conn, resp = self._request("GET", path, params, timeout=read_timeout)
    try:
      if resp.status == 410:
        raise Gone(resp.read().decode()[:200])
      if resp.status // 100 != 2:
        raise ApiError(resp.status, resp.read().decode())
      while True:
        line = resp.readline()
        if not line:
          return
        line = line.strip()
        if not line:
          continue
        event = json.loads(line)
        if event.get("type") == "ERROR":
          obj = event.get("object") or {}
          if obj.get("code") == 410:
            raise Gone(obj.get("message", ""))
          raise ApiError(obj.get("code", 500), json.dumps(obj))
        yield event
    finally:
      conn.close()

class Informer(threading.Thread):
  """List, then watch, one collection; events into `sink(event)`.

  The sink is called from this thread with one of:

    ("sync", kind, [objects])           the whole collection, after a list
    ("ADDED"|"MODIFIED"|"DELETED", kind, object)
  """

  def __init__(self, client, path, kind, sink, page_size=500,
               watch_timeout=300, backoff=(0.5, 30.0), stop=None,
               field_selector=None, optional=False, label_selector=None):
    super().__init__(name=f"informer-{kind}", daemon=True)
    self.client = client
    self.path = path
    self.kind = kind
    self.sink = sink
    self.page_size = page_size
    self.watch_timeout = watch_timeout
    self.backoff = backoff
    self.stop_event = stop or threading.Event()
    self.field_selector = field_selector
    self.label_selector = label_selector
    # A collection whose CRD may not be installed: a 404 is an empty
    # list (said once), and the list is tried again at the longest
    # backoff until the CRD appears.
    self.optional = optional
    self.missing = False
    self.resource_version = None
    self.lists = 0
    self.synced = threading.Event()
    # Why the last list or watch failed, until one succeeds: what the
    # agent says when the first list does not come (`api_problem`).
    self.last_error = None

  def _params(self, **extra):
    p = dict(extra)
    if self.field_selector:
      p["fieldSelector"] = self.field_selector
    if self.label_selector:
      p["labelSelector"] = self.label_selector
    return p

  def list_all(self):
    """Every object, paged; the collection's resourceVersion."""
    items, token = [], None
    while True:
      params = self._params(limit=self.page_size)
      if token:
        params["continue"] = token
      doc = self.client.get(self.path, params)
      items.extend(doc.get("items") or [])
      meta = doc.get("metadata") or {}
      token = meta.get("continue")
      if not token:
        return items, meta.get("resourceVersion")

  def run(self):
    delay = self.backoff[0]
    while not self.stop_event.is_set():
      try:
        if self.resource_version is None:
          items, rv = self.list_all()
          self.lists += 1
          self.sink(("sync", self.kind, items))
          self.resource_version = rv
          self.missing = False
          self.last_error = None
          self.synced.set()
          LOG.info("%s: listed %d, resourceVersion %s", self.kind,
                   len(items), rv)
        self._watch()
        delay = self.backoff[0]
      except Gone as exc:
        LOG.info("%s: 410 Gone (%s): re-listing", self.kind, exc)
        self.resource_version = None
      except (OSError, ApiError, http.client.HTTPException,
              ValueError) as exc:
        if (self.optional and isinstance(exc, ApiError)
            and exc.status == 404):
          self._missing()
          self.resource_version = None
          if self.stop_event.wait(self.backoff[1]):
            return
          continue
        self.last_error = exc
        LOG.warning("%s: %s; retrying in %.1fs", self.kind, exc, delay)
        if self.stop_event.wait(delay):
          return
        delay = min(delay * 2, self.backoff[1])

  def _missing(self):
    """An optional collection the server does not serve: none of it."""
    if self.missing:
      return
    LOG.info("%s: not served (no CustomResourceDefinition); none until "
             "it is", self.kind)
    self.missing = True
    self.sink(("sync", self.kind, []))
    self.synced.set()

  def _watch(self):
    params = self._params(watch="1", resourceVersion=self.resource_version,
                          allowWatchBookmarks="true",
                          timeoutSeconds=str(self.watch_timeout))
    for event in self.client.watch(self.path, params,
                                   read_timeout=self.watch_timeout + 30):
      if self.stop_event.is_set():
        return
      etype = event.get("type")
      obj = event.get("object") or {}
      rv = (obj.get("metadata") or {}).get("resourceVersion")
      if etype == "BOOKMARK":
        if rv:
          self.resource_version = rv
        continue
      if etype in ("ADDED", "MODIFIED", "DELETED"):
        self.sink((etype, self.kind, obj))
        if rv:
          self.resource_version = rv

def wait_synced(informers, timeout):
  """Wait until every informer has listed once."""
  deadline = time.monotonic() + timeout
  for inf in informers:
    if not inf.synced.wait(max(0.0, deadline - time.monotonic())):
      return False
  return True
