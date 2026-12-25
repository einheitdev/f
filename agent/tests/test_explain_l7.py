"""`f-agent explain --sni` / `--host`: what f-l7 decides where a hook
holds the connection, and a hostNetwork pod's connections by its
cgroup (docs/kubernetes.md § "hostNetwork pods by name").

A FirewallPolicy's rules by name hold a pod's connection at its veth,
and a hostNetwork pod's at the node's uplink, where they select it by
the cgroup its sockets are in: explain gives the pod's packets that
cgroup, and with a name says what f-l7 decides by it, as the datapath
does.
"""

import io
import json

from f_agent import explain
from f_agent import model
from f_agent import translate

import test_firewall as tf
import test_firewall_l7 as tl

AGENT_UID = "0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b"
OTHER_UID = "11111111-2222-3333-4444-555555555555"
OUT = "203.0.113.9:443/tcp"

def _cluster():
  """tf.cluster with `no-tiktok` (selecting app=web) and two hostNetwork
  pods on n1, `shop/agent` selected and `shop/other` not."""
  c = tf.cluster(tl.tiktok())
  c.pods["shop/agent"] = model.Pod(
    "shop", "agent", labels={"app": "web"}, ip="172.18.0.2", node="n1",
    phase="Running", host_network=True, uid=AGENT_UID)
  c.pods["shop/other"] = model.Pod(
    "shop", "other", labels={"app": "other"}, ip="172.18.0.2", node="n1",
    phase="Running", host_network=True, uid=OTHER_UID)
  return c

def _views(c):
  return explain.model_views(c, translate.Config(l7=True))

def _ask(c, views, src, sni=None, host=None, dst=OUT, extra=()):
  argv = ["--from", *src.split(), "--to", dst, "--json", *extra]
  if sni:
    argv += ["--sni", sni]
  if host:
    argv += ["--host", host]
  out, err = io.StringIO(), io.StringIO()
  rc = explain.cli(argv, out=out, err=err,
                   gather_fn=lambda _a: (c, views))
  assert not err.getvalue(), err.getvalue()
  return rc, json.loads(out.getvalue())

def _held(doc):
  return [h for g in doc["legs"] for h in g["hops"] if h["l7"]]

def test_a_selected_host_network_pods_name_is_reset_at_the_uplink():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/agent", sni="www.tiktok.com")
  assert rc == 1 and doc["verdict"] == "dropped"
  assert doc["headline"].startswith(
    "DROPPED by FirewallPolicy no-tiktok, rule 3 (line 13: ")
  assert "leaving by n1's uplink at n1" in doc["headline"]
  hop = doc["legs"][0]["hops"][-1]
  assert (hop["zone"], hop["hook"]) == ("uplink", "tc_egress")
  assert hop["decided_by"] == "l7"
  assert hop["l7"]["decision"]["verdict"] == "deny"
  assert hop["why"][0] == (
    "held for f-l7, which reads tls.sni www.tiktok.com: reset by "
    "FirewallPolicy no-tiktok, rule 3 (line 13: drop if pkt.proto == tcp "
    "and pkt.dst_port == 443 and tls.sni in blocked)")
  # The pod sends as its node, its packets from its own cgroup.
  assert doc["from"]["kind"] == "node" and doc["from"]["name"] == "n1"
  assert doc["from"]["host_pod"] == "shop/agent"
  assert doc["host_pod"]["cgroup"] == explain.MODEL_CGROUP_BASE
  assert doc["name"]["text"].startswith(
    "held for f-l7 at n1, leaving by n1's uplink: tls.sni www.tiktok.com "
    "is reset by FirewallPolicy no-tiktok, rule 3 (line 13: ")
  assert doc["name"]["held"][0]["verdict"] == "deny"

def test_another_name_from_it_is_sent_on():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/agent", sni="www.example.org")
  assert rc == 0 and doc["verdict"] == "allowed"
  hop = _held(doc)[0]
  assert hop["l7"]["decision"]["verdict"] == "allow"
  assert "sent on" in doc["name"]["text"]

def test_by_http_host_too():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/agent", host="a.tiktok.com",
                 dst="203.0.113.9:80/tcp")
  assert rc == 1 and doc["verdict"] == "dropped"
  assert "http.host a.tiktok.com" in _held(doc)[0]["why"][0]

def test_a_host_network_pod_it_does_not_select_is_the_node():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/other", sni="www.tiktok.com")
  assert rc == 0 and doc["verdict"] == "allowed"
  assert _held(doc) == []
  assert doc["host_pod"]["cgroup"] == explain.MODEL_CGROUP_BASE + 1
  assert "no hook on this path holds this connection" in (
    doc["name"]["text"])

def test_the_node_itself_is_not_held():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "node n1", sni="www.tiktok.com")
  assert rc == 0 and _held(doc) == []
  assert doc["host_pod"] is None

def test_a_pods_name_is_reset_at_its_veth():
  # The same walk for a pod at its veth: f-l7's decision is the hop's.
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/web", sni="www.tiktok.com")
  assert rc == 1
  hop = doc["legs"][0]["hops"][0]
  assert (hop["zone"], hop["hook"]) == ("pods", "tc_ingress")
  assert hop["verdict"] == "drop" and hop["decided_by"] == "l7"
  assert doc["headline"].startswith("DROPPED by FirewallPolicy no-tiktok")

def test_without_a_name_the_held_hop_says_what_it_depends_on():
  c = _cluster()
  rc, doc = _ask(c, _views(c), "pod shop/agent")
  assert rc == 0
  hop = _held(doc)[0]
  assert hop["l7"]["decision"] is None
  assert any(w.startswith("held for f-l7, which decides it by its name")
             for w in hop["why"])
  assert doc["name"] is None

def test_a_pod_whose_cgroup_the_node_has_not_is_the_node():
  # Exact for n1, where the agent has found no cgroup of the pod yet:
  # its packets are the node's, as the datapath takes them.
  c = _cluster()
  views = _views(c)
  views["n1"].cgroups = {}
  rc, doc = _ask(c, views, "pod shop/agent", sni="www.tiktok.com")
  assert rc == 0 and _held(doc) == []
  assert doc["host_pod"]["cgroup"] is None
  assert "has no cgroup of it" in doc["host_pod"]["text"]

def test_a_cgroup_the_table_does_not_hold_yet_is_not_held():
  # The node has the pod's cgroup and its table not yet: the node's.
  c = _cluster()
  views = _views(c)
  for name in list(views["n1"].tables):
    if name.endswith("_cg"):
      views["n1"].tables[name] = []
  rc, doc = _ask(c, views, "pod shop/agent", sni="www.tiktok.com")
  assert rc == 0 and _held(doc) == []

def test_the_text_says_it_from_a_host_network_pod():
  c = _cluster()
  out = io.StringIO()
  explain.cli(["--from", "pod", "shop/agent", "--to", OUT, "--sni",
               "www.tiktok.com"], out=out,
              gather_fn=lambda _a: (c, _views(c)))
  text = out.getvalue()
  assert text.startswith("DROPPED by FirewallPolicy no-tiktok")
  assert "pod shop/agent (hostNetwork, node n1)" in text
  assert "hostNetwork: pod shop/agent is on the host network" in text

def test_each_modelled_node_gives_the_pods_cgroups_its_own_numbers():
  c = _cluster()
  c.pods["shop/far"] = model.Pod(
    "shop", "far", labels={"app": "web"}, ip="172.18.0.3", node="n2",
    phase="Running", host_network=True,
    uid="99999999-2222-3333-4444-555555555555")
  views = _views(c)
  ids = explain.model_cgroups(c)
  assert views["n1"].cgroups == {"shop/agent": ids[AGENT_UID],
                                 "shop/other": ids[OTHER_UID]}
  assert set(views["n2"].cgroups) == {"shop/far"}
  # Its policy's table there holds the model's number.
  table = next(n for n in views["n2"].tables if n.endswith("_cg"))
  assert views["n2"].tables[table] == [
    str(views["n2"].cgroups["shop/far"])]

def test_simulate_decides_by_the_name_too():
  c = _cluster()
  out = io.StringIO()
  rc = explain.simulate_cli(
    ["--from", "pod", "shop/agent", "--to", OUT, "--sni", "www.tiktok.com",
     "--json"], out=out, err=io.StringIO(),
    gather_fn=lambda _a: (c, _views(c)), record_fn=dict)
  doc = json.loads(out.getvalue())
  assert rc == 1
  assert doc["decided"][0]["by"] == "FirewallPolicy"
  assert doc["decided"][0]["policy"] == "no-tiktok"
