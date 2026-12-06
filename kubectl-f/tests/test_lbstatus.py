"""status: the LoadBalancerPools section and its problems."""

import copy

from kubectl_f import lbstatus
from kubectl_f import status

from fakes import FakeKube, node
from test_status import agent_doc, cluster, run

POOL = {"apiVersion": "f.einheit.dev/v1alpha1", "kind": "LoadBalancerPool",
        "metadata": {"name": "lan"},
        "spec": {"addresses": ["192.0.2.10-192.0.2.20", "2001:db8::/120"]},
        "status": {"total": 267, "used": 2, "free": 265, "problem": ""}}

def svc(name, ingress=(), cls=lbstatus.LB_CLASS, **spec):
  body = {"type": "LoadBalancer", **spec}
  if cls:
    body["loadBalancerClass"] = cls
  return {"apiVersion": "v1", "kind": "Service",
          "metadata": {"name": name, "namespace": "demo"}, "spec": body,
          "status": {"loadBalancer": {
            "ingress": [{"ip": ip} for ip in ingress]}}}

def lb_doc(announcing=(), allocator=False, **over):
  return {"pools": 1, "allocator": allocator, "alive": True,
          "nodeports": True, "frozen": False, "errors": {},
          "default_refused": "",
          "announcing": [{"address": a, "service": s, "pool": "lan",
                          "interface": "eth0"} for a, s in announcing],
          **over}

def rows(a=None, b=None):
  return [{"node": "a", "agent": {"lb": a if a is not None else lb_doc(
             allocator=True)}},
          {"node": "b", "agent": {"lb": b if b is not None else lb_doc()}}]

def test_no_pool_is_no_section():
  assert lbstatus.collect(FakeKube([svc("web")]), rows()) is None
  k = cluster({"f-a": agent_doc("a"), "f-b": agent_doc("b")})
  rc, text = run(k)
  assert rc == 0 and "POOL" not in text
  assert status.collect(k)["loadbalancer"] is None

def test_pools_addresses_and_who_announces_them():
  k = FakeKube([POOL, svc("web", ["192.0.2.10", "2001:db8::1"]),
                svc("other", ["203.0.113.7"], cls="example.com/x"),
                svc("plain", ["203.0.113.8"], cls=None)])
  got = lbstatus.collect(k, rows(
    b=lb_doc([("192.0.2.10", "demo/web"), ("2001:db8::1", "demo/web")])))
  assert got["problems"] == []
  assert got["allocator"] == "a"
  assert got["pools"] == [{
    "name": "lan", "default": False, "used": 2, "free": 265, "problem": "",
    "addresses": ["192.0.2.10-192.0.2.20", "2001:db8::/120"]}]
  assert got["addresses"] == [
    {"address": "192.0.2.10", "service": "demo/web", "pool": "lan",
     "announced_by": ["b"]},
    {"address": "2001:db8::1", "service": "demo/web", "pool": "lan",
     "announced_by": ["b"]}]
  text = "\n".join(lbstatus.format_section(got))
  assert "lan   192.0.2.10-192.0.2.20,2001:db8::/120  no       2     265" in (
    text)
  assert "192.0.2.10   demo/web  lan   b" in text
  assert text.endswith("LoadBalancer addresses are allocated by a")

def test_an_address_nobody_or_two_nodes_announce_is_a_problem():
  k = FakeKube([POOL, svc("web", ["192.0.2.10"]),
                svc("api", ["192.0.2.11"], externalTrafficPolicy="Local")])
  both = lb_doc([("192.0.2.10", "demo/web")])
  got = lbstatus.collect(k, rows(a=dict(both, allocator=True), b=both))
  assert got["problems"] == [
    "192.0.2.11 (demo/api) is announced by no node: no node selected by "
    "the pool has a ready endpoint of it",
    "192.0.2.10 (demo/web) is announced by a and b at once"]
  assert "NOBODY" in "\n".join(lbstatus.format_section(got))

def test_a_service_without_its_address_is_a_problem():
  k = FakeKube([POOL, svc("web"), svc("plain", cls=None)])
  got = lbstatus.collect(k, rows())
  assert got["problems"] == [
    "Service demo/web has no LoadBalancer address (kubectl describe svc "
    "-n demo web says why)"]

def test_a_classless_service_is_f_s_only_with_a_default_pool():
  pool = copy.deepcopy(POOL)
  pool["spec"]["default"] = True
  k = FakeKube([pool, svc("plain", cls=None)])
  assert len(lbstatus.collect(k, rows())["problems"]) == 1
  # MetalLB is there: the agents say they leave such Services alone.
  refused = lb_doc(allocator=True, default_refused="MetalLB is installed")
  assert lbstatus.collect(k, rows(a=refused))["problems"] == []

def test_a_pool_s_own_problem_and_a_missing_allocator_are_said():
  pool = copy.deepcopy(POOL)
  pool["status"]["problem"] = "addresses: nope is not an address"
  got = lbstatus.collect(FakeKube([pool]), rows(a=lb_doc()))
  assert got["problems"] == [
    "LoadBalancerPool lan: addresses: nope is not an address",
    "no node allocates LoadBalancer addresses (the Lease f-lb/allocator "
    "has no live holder among the agents)"]
  assert got["allocator"] is None

def test_a_default_pool_on_a_cloud_is_a_problem():
  pool = copy.deepcopy(POOL)
  pool["spec"]["default"] = True
  n = node("a")
  n["spec"] = {"providerID": "gce://proj/zone/a"}
  kind = node("b")
  kind["spec"] = {"providerID": "kind://docker/f/b"}
  assert lbstatus.cloud_of([kind]) is None
  got = lbstatus.collect(FakeKube([pool]), rows(), [kind, n])
  (problem,) = got["problems"]
  assert "Google Cloud" in problem and "f.einheit.dev/lb" in problem
  assert lbstatus.collect(FakeKube([POOL]), rows(), [n])["problems"] == []

def test_the_report_has_the_section_and_its_problems_fail_the_verdict():
  docs = {"f-a": agent_doc("a", lb=lb_doc(allocator=True)),
          "f-b": agent_doc("b", lb=lb_doc())}
  k = cluster(docs)
  k.put(POOL)
  k.put(svc("web", ["192.0.2.10"]))
  rc, text = run(k)
  assert rc == 1
  assert "POOL  ADDRESSES" in text
  assert "- 192.0.2.10 (demo/web) is announced by no node" in text
  docs["f-b"]["lb"] = lb_doc([("192.0.2.10", "demo/web")])
  rc, text = run(k)
  assert rc == 0, text
  assert "192.0.2.10  demo/web  lan   b" in text
