"""The informer against a fake API server: list, paging, watch, bookmarks,
resume, and the re-list a 410 Gone demands."""

import http.server
import json
import threading
import time
import urllib.parse

import pytest

from f_agent import kube

def pod(name, rv, labels=None):
  return {"metadata": {"name": name, "namespace": "default",
                       "resourceVersion": str(rv),
                       "labels": labels or {}},
          "spec": {}, "status": {}}

class FakeApi:
  """A scripted API server for one collection.

  `lists` is a queue of list answers (each a list of pages); `watches` a
  queue of watch answers, each a list of events (or an int: an HTTP
  status). Every request is recorded.
  """

  def __init__(self):
    self.lists = []
    self.watches = []
    self.requests = []
    self.lock = threading.Lock()
    api = self

    class Handler(http.server.BaseHTTPRequestHandler):
      protocol_version = "HTTP/1.1"

      def log_message(self, *args):
        pass

      def do_GET(self):
        url = urllib.parse.urlparse(self.path)
        q = dict(urllib.parse.parse_qsl(url.query))
        with api.lock:
          api.requests.append((url.path, q))
        if q.get("watch") == "1":
          return self.watch(q)
        return self.list(q)

      def list(self, q):
        with api.lock:
          if q.get("continue"):
            pages = api.current_pages
            if pages == "gone":
              return self.status(410)
          else:
            pages = api.lists.pop(0) if api.lists else [[[], "1"]]
            api.current_pages = pages
          idx = int(q.get("continue", "0") or 0)
        items, rv = pages[idx]
        meta = {"resourceVersion": rv}
        if idx + 1 < len(pages):
          meta["continue"] = str(idx + 1)
        body = json.dumps({"items": items, "metadata": meta}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def status(self, code):
        body = json.dumps({"kind": "Status", "code": code}).encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

      def watch(self, q):
        with api.lock:
          script = api.watches.pop(0) if api.watches else None
        if script is None:
          # Nothing scripted: hold the watch open briefly, then end it.
          time.sleep(0.2)
          script = []
        if isinstance(script, int):
          return self.status(script)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        for ev in script:
          line = (json.dumps(ev) + "\n").encode()
          self.wfile.write(f"{len(line):x}\r\n".encode() + line + b"\r\n")
          self.wfile.flush()
        self.wfile.write(b"0\r\n\r\n")

    self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    self.port = self.server.server_address[1]
    threading.Thread(target=self.server.serve_forever, daemon=True).start()

  def close(self):
    self.server.shutdown()

  def watch_rvs(self):
    with self.lock:
      return [q.get("resourceVersion") for _p, q in self.requests
              if q.get("watch") == "1"]

@pytest.fixture
def api():
  a = FakeApi()
  yield a
  a.close()

def run_informer(api, until, timeout=5.0):
  events = []
  client = kube.Client("127.0.0.1", api.port, scheme="http", timeout=5)
  inf = kube.Informer(client, "/api/v1/pods", "pods", events.append,
                      page_size=2, watch_timeout=1, backoff=(0.05, 0.1))
  inf.start()
  deadline = time.time() + timeout
  while time.time() < deadline and not until(events):
    time.sleep(0.02)
  inf.stop_event.set()
  return inf, events

def test_lists_every_page_then_watches_from_the_lists_version(api):
  api.lists.append([[[pod("a", 1), pod("b", 2)], "10"],
                    [[pod("c", 3)], "10"]])
  api.watches.append([{"type": "ADDED", "object": pod("d", 11)}])
  inf, events = run_informer(api, lambda e: len(e) >= 2)
  assert events[0][0] == "sync"
  assert [o["metadata"]["name"] for o in events[0][2]] == ["a", "b", "c"]
  assert events[1][0] == "ADDED" and events[1][2]["metadata"]["name"] == "d"
  assert api.watch_rvs()[0] == "10"
  assert inf.lists == 1

def test_bookmarks_and_a_resumed_watch_keep_the_version(api):
  api.lists.append([[[pod("a", 1)], "10"]])
  api.watches.append([
    {"type": "MODIFIED", "object": pod("a", 12)},
    {"type": "BOOKMARK", "object": {"metadata": {"resourceVersion": "20"}}},
  ])
  api.watches.append([{"type": "DELETED", "object": pod("a", 21)}])
  inf, events = run_informer(api, lambda e: any(x[0] == "DELETED"
                                                for x in e))
  kinds = [e[0] for e in events]
  assert kinds == ["sync", "MODIFIED", "DELETED"]
  # The second watch resumed from the bookmark, with no re-list.
  assert api.watch_rvs()[:2] == ["10", "20"]
  assert inf.lists == 1

def test_an_error_event_410_is_a_relist(api):
  api.lists.append([[[pod("a", 1), pod("b", 2)], "10"]])
  api.watches.append([{"type": "ERROR", "object": {
    "kind": "Status", "code": 410, "message": "too old resource version"}}])
  # After the re-list, b is gone: deleted while nobody watched.
  api.lists.append([[[pod("a", 1)], "30"]])
  inf, events = run_informer(api, lambda e: sum(x[0] == "sync"
                                                for x in e) >= 2)
  syncs = [e for e in events if e[0] == "sync"]
  assert len(syncs) == 2
  assert [o["metadata"]["name"] for o in syncs[1][2]] == ["a"]
  assert "30" in api.watch_rvs()
  assert inf.lists == 2

def test_an_http_410_on_watch_is_a_relist(api):
  api.lists.append([[[pod("a", 1)], "10"]])
  api.watches.append(410)
  api.lists.append([[[pod("a", 1)], "40"]])
  inf, events = run_informer(api, lambda e: sum(x[0] == "sync"
                                                for x in e) >= 2)
  assert inf.lists >= 2

def test_a_server_error_backs_off_and_resumes(api):
  api.lists.append([[[pod("a", 1)], "10"]])
  api.watches.append(500)
  api.watches.append([{"type": "ADDED", "object": pod("z", 11)}])
  inf, events = run_informer(api, lambda e: any(x[0] == "ADDED"
                                                for x in e))
  assert [e[0] for e in events] == ["sync", "ADDED"]
  # Resumed from the same version; a 500 is not a reason to re-list.
  assert api.watch_rvs()[:2] == ["10", "10"]
  assert inf.lists == 1

def test_the_agent_store_replaces_on_sync():
  from f_agent import agent
  store = agent.Store()
  store.apply(("sync", "pods", [pod("a", 1), pod("b", 2)]))
  store.apply(("MODIFIED", "pods", pod("a", 3, {"x": "1"})))
  assert store.snapshot().pods["default/a"].labels == {"x": "1"}
  store.apply(("sync", "pods", [pod("a", 4)]))
  assert set(store.snapshot().pods) == {"default/a"}
  store.apply(("DELETED", "pods", pod("a", 5)))
  assert not store.snapshot().pods
  store.apply(("ADDED", "namespaces", {"metadata": {"name": "x"}}))
  ns = store.snapshot().namespaces["x"]
  assert ns.labels["kubernetes.io/metadata.name"] == "x"

def test_the_store_files_every_kind_where_translation_reads_it():
  from f_agent import agent
  store = agent.Store()
  store.apply(("sync", "networkpolicies", [
    {"metadata": {"name": "p", "namespace": "x"},
     "spec": {"podSelector": {}}}]))
  store.apply(("sync", "nodes", [
    {"metadata": {"name": "n1"}, "spec": {"podCIDR": "10.244.1.0/24"},
     "status": {"addresses": [{"type": "InternalIP",
                               "address": "172.18.0.2"}]}}]))
  c = store.snapshot()
  assert set(c.policies) == {"x/p"}
  assert c.nodes["n1"].pod_cidr == "10.244.1.0/24"
  assert c.nodes["n1"].internal_ips == ("172.18.0.2",)
