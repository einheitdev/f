"""lbpool.py: which Service gets which LoadBalancer address.

Ranges, the class rules (f's class, class-less Services only from a
default pool and never beside MetalLB), requested addresses, no
sharing, dual stack, exhaustion, release, and that an allocation is
re-derived from the Services' status alone (a restart, another node's
allocator), and the choice of the announcing node.
"""

import collections
import ipaddress

import pytest

from f_agent import lbpool

def pool(name="lan", addresses=("192.0.2.10-192.0.2.12",), **spec):
  return lbpool.Pool.from_api({
    "metadata": {"name": name},
    "spec": {"addresses": list(addresses), **spec}})

def svc(name, ingress=(), cls=lbpool.LB_CLASS, ns="demo", created="",
        annotations=None, labels=None, **spec):
  body = {"type": "LoadBalancer", **spec}
  if cls is not None:
    body["loadBalancerClass"] = cls
  return lbpool.Svc.from_api({
    "metadata": {"name": name, "namespace": ns, "uid": f"uid-{name}",
                 "creationTimestamp": created or f"2026-01-01T00:00:{name}",
                 "annotations": annotations or {}, "labels": labels or {}},
    "spec": body,
    "status": {"loadBalancer": {"ingress": [{"ip": ip} for ip in ingress]}}})

def settle(pools, services, **kw):
  """Allocate, write the result into the Services as the allocator
  would, and allocate again: (first result, second result, Services)."""
  first = lbpool.allocate(pools, services, **kw)
  after = []
  for s in services:
    if s.key in first.assign:
      s = svc(s.name, first.assign[s.key], cls=s.lb_class, ns=s.namespace,
              created=s.created, labels=s.labels,
              annotations=_notes(s),
              ipFamilies=["IPv4" if v == 4 else "IPv6" for v in s.families],
              **({"ipFamilyPolicy": "RequireDualStack"} if s.require_dual
                 else {}))
    after.append(s)
  return first, lbpool.allocate(pools, after, **kw), after

def _notes(s):
  out = {}
  if s.requested:
    out[lbpool.ADDRESS_ANNOTATION] = ",".join(str(a) for a in s.requested)
  if s.pool:
    out[lbpool.POOL_ANNOTATION] = s.pool
  return out

# -- ranges -------------------------------------------------------------------

@pytest.mark.parametrize("text, first, last, size", [
  ("192.0.2.10-192.0.2.12", "192.0.2.10", "192.0.2.12", 3),
  ("192.0.2.8/30", "192.0.2.8", "192.0.2.11", 4),
  ("192.0.2.9/30", "192.0.2.8", "192.0.2.11", 4),
  ("192.0.2.7", "192.0.2.7", "192.0.2.7", 1),
  (" 2001:db8::10 - 2001:db8::1f ", "2001:db8::10", "2001:db8::1f", 16),
  ("2001:db8:1::/64", "2001:db8:1::", "2001:db8:1:0:ffff:ffff:ffff:ffff",
   2 ** 64),
])
def test_a_range_is_a_span_a_cidr_or_one_address(text, first, last, size):
  r = lbpool.parse_range(text)
  assert (str(r.first), str(r.last), r.size) == (first, last, size)

@pytest.mark.parametrize("text", [
  "192.0.2.12-192.0.2.10", "192.0.2.1-2001:db8::1", "lan", "192.0.2.300",
  "192.0.2.0/33", ""])
def test_a_bad_range_is_a_problem_and_the_pool_gives_nothing(text):
  p = pool(addresses=[text, "192.0.2.50"])
  assert p.problems
  res = lbpool.allocate([p], [svc("a")])
  assert res.assign == {"demo/a": ()}
  assert res.pending["demo/a"][0] == "NoAddressAvailable"

def test_a_pool_without_addresses_or_of_an_unknown_kind_is_a_problem():
  assert pool(addresses=[]).problems == ("addresses: none",)
  assert "only l2" in pool(announce={"type": "bgp"}).problems[0]
  assert pool(serviceSelector={"matchExpressions": [
    {"key": "a", "operator": "Near"}]}).problems

def test_a_pool_counts_its_addresses_and_caps_what_json_cannot_hold():
  p = pool(addresses=["192.0.2.0/30", "2001:db8::/64"])
  assert p.total == 4 + 2 ** 64
  assert lbpool.pool_status(p, 3) == {
    "total": lbpool.COUNT_MAX, "used": 3, "free": lbpool.COUNT_MAX - 3,
    "problem": ""}

def test_pools_that_share_addresses_say_so():
  a, b, c = (pool("a"), pool("b", ["192.0.2.12-192.0.2.20"]),
             pool("c", ["192.0.2.100"]))
  assert lbpool.overlaps([a, b, c]) == {"a": ["b"], "b": ["a"]}
  assert "shares addresses with b" in lbpool.pool_status(
    a, 0, ["b"])["problem"]

# -- whose Services -----------------------------------------------------------

def test_f_s_class_gets_the_first_free_address_oldest_service_first():
  res = lbpool.allocate([pool()], [svc("b"), svc("a")])
  assert res.assign == {"demo/a": ("192.0.2.10",),
                        "demo/b": ("192.0.2.11",)}
  assert res.used == {"lan": 2}
  assert not res.pending and not res.kept

def test_a_classless_service_is_left_alone_without_a_default_pool():
  res = lbpool.allocate([pool()], [svc("a", cls=None)])
  assert res.assign == {} and res.pending == {} and res.foreign == []

def test_a_default_pool_takes_classless_services():
  res = lbpool.allocate([pool(default=True)], [svc("a", cls=None)])
  assert res.assign == {"demo/a": ("192.0.2.10",)}

def test_a_default_pool_takes_none_beside_metallb():
  pools = [pool(default=True)]
  services = [svc("a", cls=None), svc("b")]
  res = lbpool.allocate(pools, services, default_ok=False)
  # f's own class is still served.
  assert res.assign == {"demo/b": ("192.0.2.10",)}

def test_another_class_is_never_touched():
  res = lbpool.allocate([pool(default=True)], [
    svc("a", cls="metallb.io/metallb"),
    svc("b", ["192.0.2.10"], cls="example.com/other")])
  assert res.assign == {} and res.kept == {}

def test_an_address_in_a_status_f_does_not_own_is_given_to_nobody():
  # A class-less Service kept the address f gave it before MetalLB
  # came, and another class wrote one of the pool's: both are in use.
  res = lbpool.allocate([pool(default=True)], [
    svc("a", ["192.0.2.10"], cls=None),
    svc("b", ["192.0.2.11"], cls="example.com/other"),
    svc("c"), svc("d")], default_ok=False)
  assert res.assign == {"demo/c": ("192.0.2.12",), "demo/d": ()}
  assert res.kept == {} and res.used == {"lan": 3}

def test_a_classless_service_with_somebody_else_s_address_is_foreign():
  # A cloud controller wrote it: f does not replace it, even as the
  # default.
  res = lbpool.allocate([pool(default=True)], [
    svc("a", ["203.0.113.9"], cls=None)])
  assert res.assign == {} and res.foreign == ["demo/a"]

def test_a_hostname_or_proxied_entry_is_foreign_too():
  s = lbpool.Svc.from_api({
    "metadata": {"name": "a", "namespace": "demo"},
    "spec": {"type": "LoadBalancer"},
    "status": {"loadBalancer": {"ingress": [{"hostname": "x.elb"}]}}})
  assert lbpool.allocate([pool(default=True)], [s]).foreign == ["demo/a"]

def test_a_service_that_is_no_loadbalancer_gets_nothing():
  res = lbpool.allocate([pool()], [svc("a", type="ClusterIP")])
  assert res.assign == {}

def test_selectors_decide_which_pool_takes_a_service():
  pools = [
    pool("a", ["192.0.2.10"], serviceSelector={
      "matchLabels": {"tier": "edge"}}),
    pool("b", ["192.0.2.20"], namespaceSelector={
      "matchLabels": {"kubernetes.io/metadata.name": "shop"}}),
  ]
  services = [svc("1", labels={"tier": "edge"}), svc("2", ns="shop"),
              svc("3")]
  res = lbpool.allocate(pools, services, {"shop": {"team": "x"}})
  assert res.assign == {"demo/1": ("192.0.2.10",),
                        "shop/2": ("192.0.2.20",), "demo/3": ()}
  assert "no LoadBalancerPool takes" in res.pending["demo/3"][1]

def test_a_classless_service_no_default_pool_selects_is_not_f_s():
  pools = [pool(default=True, serviceSelector={"matchLabels": {"x": "y"}})]
  res = lbpool.allocate(pools, [svc("a", cls=None)])
  assert res.assign == {} and res.pending == {}

# -- stability ----------------------------------------------------------------

def test_what_a_status_holds_is_kept_whatever_the_order():
  # "b" was given .10 when it was alone; "a" is older by its name.
  res = lbpool.allocate([pool()], [svc("a"), svc("b", ["192.0.2.10"])])
  assert res.assign == {"demo/b": ("192.0.2.10",),
                        "demo/a": ("192.0.2.11",)}
  assert res.kept == {"192.0.2.10": ("demo/b", "lan")}

def test_an_allocation_is_the_same_after_a_restart():
  pools = [pool(), pool("v6", ["2001:db8::10-2001:db8::11"])]
  services = [svc(str(i), ipFamilies=["IPv4", "IPv6"]) for i in range(3)]
  first, second, _ = settle(pools, services)
  assert second.assign == first.assign
  assert set(second.kept) == {ip for ips in first.assign.values()
                              for ip in ips}

def test_exhaustion_is_said_and_a_release_is_taken_up():
  pools = [pool(addresses=["192.0.2.10-192.0.2.11"])]
  services = [svc("a"), svc("b"), svc("c")]
  first, _second, after = settle(pools, services)
  assert first.assign["demo/c"] == ()
  assert first.pending["demo/c"] == (
    "NoAddressAvailable", "no IPv4 address is free in lan")
  assert first.used == {"lan": 2}
  # "a" is deleted: its address is free, and "c" gets it.
  res = lbpool.allocate(pools, after[1:])
  assert res.assign == {"demo/b": ("192.0.2.11",),
                        "demo/c": ("192.0.2.10",)}
  assert not res.pending

def test_an_address_two_services_hold_stays_with_the_older():
  # Two allocators wrote at once: the next pass undoes one.
  res = lbpool.allocate([pool()], [
    svc("young", ["192.0.2.10"], created="2026-02-02T00:00:00Z"),
    svc("old", ["192.0.2.10"], created="2026-01-01T00:00:00Z")])
  assert res.assign == {"demo/old": ("192.0.2.10",),
                        "demo/young": ("192.0.2.11",)}

def test_an_address_of_a_pool_that_went_is_replaced():
  res = lbpool.allocate([pool()], [svc("a", ["198.51.100.1"])])
  assert res.assign == {"demo/a": ("192.0.2.10",)}
  assert res.kept == {}

def test_a_pool_that_shrank_moves_only_those_outside():
  small = pool(addresses=["192.0.2.11-192.0.2.12"])
  res = lbpool.allocate([small], [svc("a", ["192.0.2.10"]),
                                  svc("b", ["192.0.2.11"])])
  assert res.assign == {"demo/a": ("192.0.2.12",),
                        "demo/b": ("192.0.2.11",)}

# -- requests -----------------------------------------------------------------

def test_a_requested_address_is_given():
  for how in ({"annotations": {lbpool.ADDRESS_ANNOTATION: "192.0.2.12"}},
              {"loadBalancerIP": "192.0.2.12"}):
    res = lbpool.allocate([pool()], [svc("a", **how)])
    assert res.assign == {"demo/a": ("192.0.2.12",)}

def test_a_request_moves_a_service_off_the_address_it_had():
  res = lbpool.allocate([pool()], [svc("a", ["192.0.2.10"], annotations={
    lbpool.ADDRESS_ANNOTATION: "192.0.2.12"})])
  assert res.assign == {"demo/a": ("192.0.2.12",)}

def test_an_address_is_not_shared():
  res = lbpool.allocate([pool()], [
    svc("a", ["192.0.2.10"]),
    svc("b", annotations={lbpool.ADDRESS_ANNOTATION: "192.0.2.10"})])
  assert res.assign == {"demo/a": ("192.0.2.10",), "demo/b": ()}
  reason, message = res.pending["demo/b"]
  assert reason == "AddressInUse" and "demo/a" in message

def test_a_request_outside_every_pool_or_that_is_no_address_is_refused():
  res = lbpool.allocate([pool()], [
    svc("a", annotations={lbpool.ADDRESS_ANNOTATION: "203.0.113.1"}),
    svc("b", annotations={lbpool.ADDRESS_ANNOTATION: "the-nice-one"})])
  assert res.assign == {"demo/a": (), "demo/b": ()}
  assert res.pending["demo/a"][0] == "AddressNotInPool"
  assert "not an address" in res.pending["demo/b"][1]

def test_a_pool_without_auto_assign_gives_only_on_request():
  pools = [pool("reserved", ["192.0.2.50-192.0.2.51"], autoAssign=False)]
  res = lbpool.allocate(pools, [
    svc("a"),
    svc("b", annotations={lbpool.ADDRESS_ANNOTATION: "192.0.2.51"}),
    svc("c", annotations={lbpool.POOL_ANNOTATION: "reserved"})])
  assert res.assign == {"demo/a": (), "demo/b": ("192.0.2.51",),
                        "demo/c": ("192.0.2.50",)}
  assert "only on request" in res.pending["demo/a"][1]

def test_a_named_pool_is_the_only_one_used():
  pools = [pool("a", ["192.0.2.10"]), pool("b", ["192.0.2.20"])]
  res = lbpool.allocate(pools, [
    svc("x", annotations={lbpool.POOL_ANNOTATION: "b"}),
    svc("y", annotations={lbpool.POOL_ANNOTATION: "nope"})])
  assert res.assign == {"demo/x": ("192.0.2.20",), "demo/y": ()}
  assert "asks for pool nope" in res.pending["demo/y"][1]

# -- dual stack ---------------------------------------------------------------

DUAL = [pool("v4", ["192.0.2.10"]), pool("v6", ["2001:db8::10"])]

def test_a_dual_stack_service_gets_one_of_each_in_its_families_order():
  res = lbpool.allocate(DUAL, [svc("a", ipFamilies=["IPv6", "IPv4"])])
  assert res.assign == {"demo/a": ("2001:db8::10", "192.0.2.10")}
  assert res.used == {"v4": 1, "v6": 1}

def test_a_single_stack_service_gets_its_own_family():
  res = lbpool.allocate(DUAL, [svc("a", ipFamilies=["IPv6"])])
  assert res.assign == {"demo/a": ("2001:db8::10",)}

def test_require_dual_stack_is_all_or_nothing():
  services = [svc("a", ipFamilies=["IPv4", "IPv6"],
                  ipFamilyPolicy="RequireDualStack"),
              svc("b", ipFamilies=["IPv4"])]
  res = lbpool.allocate([DUAL[0]], services)
  # "a" does not hold the IPv4 address it cannot use: "b" gets it.
  assert res.assign == {"demo/a": (), "demo/b": ("192.0.2.10",)}
  assert "no LoadBalancerPool that takes this Service has IPv6" in (
    res.pending["demo/a"][1])

def test_prefer_dual_stack_takes_what_there_is_and_says_what_is_missing():
  res = lbpool.allocate([DUAL[0]], [svc(
    "a", ipFamilies=["IPv4", "IPv6"], ipFamilyPolicy="PreferDualStack")])
  assert res.assign == {"demo/a": ("192.0.2.10",)}
  assert res.pending["demo/a"][0] == "NoAddressAvailable"

def test_a_second_address_of_one_family_in_a_status_is_dropped():
  res = lbpool.allocate([pool()], [svc("a", ["192.0.2.10", "192.0.2.11"])])
  assert res.assign == {"demo/a": ("192.0.2.10",)}

# -- who announces ------------------------------------------------------------

NODES = {f"n{i}": ("eth0",) for i in range(5)}

def test_every_node_picks_the_same_announcer_and_services_spread():
  picks = collections.Counter(
    lbpool.choose(f"demo/s{i}", sorted(NODES)) for i in range(200))
  assert set(picks) == set(NODES)
  assert min(picks.values()) > 15
  assert lbpool.choose("demo/a", ["n1", "n0"]) == lbpool.choose(
    "demo/a", ["n0", "n1"])
  assert lbpool.choose("demo/a", []) is None

def test_a_node_that_leaves_moves_only_its_own_services():
  keys = [f"demo/s{i}" for i in range(200)]
  before = {k: lbpool.choose(k, sorted(NODES)) for k in keys}
  rest = sorted(n for n in NODES if n != "n2")
  after = {k: lbpool.choose(k, rest) for k in keys}
  assert all(after[k] == before[k] for k in keys if before[k] != "n2")
  assert all(after[k] != "n2" for k in keys)

def test_candidates_are_the_live_selected_nodes_with_the_interface():
  labels = {"n0": {"edge": "yes"}, "n1": {"edge": "yes"}, "n2": {}}
  alive = {"n0": ("eth0", "bond0"), "n1": ("eth0",), "n2": ("eth0",)}
  s = svc("a")
  assert lbpool.candidates(pool(), s, alive, labels, ()) == [
    "n0", "n1", "n2"]
  edge = pool(announce={"nodeSelector": {"matchLabels": {"edge": "yes"}}})
  assert lbpool.candidates(edge, s, alive, labels, ()) == ["n0", "n1"]
  bond = pool(announce={"interface": "bond0"})
  assert bond.interface == "bond0"
  assert lbpool.candidates(bond, s, alive, labels, ()) == ["n0"]
  del alive["n0"]
  assert lbpool.candidates(edge, s, alive, labels, ()) == ["n1"]

def test_a_local_service_is_announced_only_where_it_has_a_ready_endpoint():
  s = svc("a", externalTrafficPolicy="Local")
  assert s.local
  alive = dict(NODES)
  assert lbpool.candidates(pool(), s, alive, {}, {"n3"}) == ["n3"]
  assert lbpool.candidates(pool(), s, alive, {}, set()) == []

def test_addresses_are_canonical_text():
  res = lbpool.allocate([pool(addresses=["2001:DB8:0::10"])], [
    svc("a", ["2001:db8:0:0::10"], ipFamilies=["IPv6"])])
  assert res.assign == {"demo/a": ("2001:db8::10",)}
  assert ipaddress.ip_address("2001:db8::10") in pool(
    addresses=["2001:db8::/64"])
