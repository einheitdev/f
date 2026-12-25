"""Gateway API TLS passthrough as f's GatewayClass reads it (gwapi.py):
hostnames, listener validation, route attachment and its reasons, the
references and their grants, the node ports, and the routes document's
order."""

from f_agent import gwapi
from f_agent import model

CLASS = {"metadata": {"name": "f", "generation": 1},
         "spec": {"controllerName": gwapi.CONTROLLER}}
OTHER_CLASS = {"metadata": {"name": "eg", "generation": 1},
               "spec": {"controllerName": "gateway.envoyproxy.io/x"}}

def listener(name, port=443, host=None, protocol="TLS", mode="Passthrough",
             kinds=None, from_="Same", selector=None):
  li = {"name": name, "port": port, "protocol": protocol,
        "allowedRoutes": {"namespaces": {"from": from_}}}
  if host:
    li["hostname"] = host
  if protocol == "TLS" and mode:
    li["tls"] = {"mode": mode}
  if kinds is not None:
    li["allowedRoutes"]["kinds"] = [{"kind": k} for k in kinds]
  if selector is not None:
    li["allowedRoutes"]["namespaces"]["selector"] = selector
  return li

def gateway(name, listeners, ns="app", cls="f", gen=3):
  return {"metadata": {"name": name, "namespace": ns, "generation": gen,
                       "uid": f"uid-{name}"},
          "spec": {"gatewayClassName": cls, "listeners": listeners}}

def route(name, hosts, backends, parents, ns="app", ts="2026-12-01T00:00:00Z",
          gen=2):
  return {"metadata": {"name": name, "namespace": ns, "generation": gen,
                       "creationTimestamp": ts},
          "spec": {"parentRefs": parents, "hostnames": hosts,
                   "rules": [{"backendRefs": backends}]}}

def svc(ns, name, port=443, target=8443):
  return model.Service(namespace=ns, name=name, cluster_ips=("10.96.0.9",),
                       ports=(model.ServicePort("https", port, "TCP",
                                                target_port=target),))

def eps(ns, name, addrs, port=8443, family=4, ready=True):
  return model.EndpointSlice(
    namespace=ns, name=f"{name}-x{family}", service=name,
    ports=(("https", port, "TCP"),), family=family,
    endpoints=tuple(model.Endpoint(a, ready=ready) for a in addrs))

def run(gateways, routes, grants=(), services=None, slices=(),
        namespaces=None, existing=None, addresses=None, ready=None,
        classes=(CLASS,)):
  services = services if services is not None else {
    "app/one": svc("app", "one"), "app/two": svc("app", "two")}
  return gwapi.plan(list(classes), list(gateways), list(routes), list(grants),
                    services, list(slices), namespaces or {}, existing or {},
                    addresses or {}, ready or {})

def cond(status_conditions, kind):
  return next(c for c in status_conditions if c["type"] == kind)

def test_hostnames_intersect_as_the_gateway_api_says():
  i = gwapi.intersect
  assert i(None, "abc.example.com") == "abc.example.com"
  assert i("abc.example.com", "abc.example.com") == "abc.example.com"
  assert i("*.example.com", "abc.example.com") == "abc.example.com"
  assert i("*.example.com", "a.b.example.com") == "a.b.example.com"
  assert i("*.example.com", "example.com") is None
  assert i("abc.example.com", "*.example.com") == "abc.example.com"
  assert i("*.example.com", "*.com") == "*.example.com"
  assert i("*.com", "*.example.com") == "*.example.com"
  assert i("*.example.com", "*.example.org") is None
  assert i("abc.example.com", "def.example.com") is None
  assert i("abc.example.com", None) == "abc.example.com"

def test_specificity_puts_exact_names_first_then_longer_wildcards():
  hosts = ["*", "*.com", "abc.example.com", "*.example.com", "x.io"]
  assert sorted(hosts, key=gwapi.specificity) == [
    "abc.example.com", "x.io", "*.example.com", "*.com", "*"]

def test_only_f_classes_are_answered_and_accepted():
  p = run([], [], classes=(CLASS, OTHER_CLASS))
  assert set(p.classes) == {"f"}
  st = p.classes["f"]
  assert cond(st["conditions"], "Accepted")["status"] == "True"
  assert cond(st["conditions"], "Accepted")["observedGeneration"] == 1
  assert {"name": "TLSRoute"} in st["supportedFeatures"]
  bad = dict(CLASS, spec=dict(CLASS["spec"], parametersRef={"name": "x"}))
  st = run([], [], classes=(bad,)).classes["f"]
  assert cond(st["conditions"], "Accepted")["reason"] == "InvalidParameters"

def test_a_gateway_of_another_class_is_left_alone():
  p = run([gateway("gw", [listener("a")], cls="eg")], [])
  assert not p.gateways and not p.ports and p.document["listeners"] == []

def test_listeners_f_does_not_serve_say_why():
  gw = gateway("gw", [
    listener("ok"),
    listener("term", port=8443, mode="Terminate"),
    listener("http", port=80, protocol="HTTP"),
    listener("kinds", port=9443, kinds=["TLSRoute", "TCPRoute"]),
    listener("nokinds", port=9444, kinds=["TCPRoute"])])
  p = run([gw], [], addresses={"app/gw": ["192.0.2.10"]},
          ready={"app/gw": 2})
  by = {li["name"]: li for li in p.gateways["app/gw"]["listeners"]}
  assert cond(by["ok"]["conditions"], "Accepted")["status"] == "True"
  assert cond(by["ok"]["conditions"], "Programmed")["status"] == "True"
  assert by["ok"]["supportedKinds"] == [
    {"group": gwapi.GROUP, "kind": "TLSRoute"}]
  assert cond(by["term"]["conditions"], "Accepted")["reason"] == (
    "UnsupportedValue")
  assert by["term"]["supportedKinds"] == []
  assert cond(by["http"]["conditions"], "Accepted")["reason"] == (
    "UnsupportedProtocol")
  assert by["http"]["supportedKinds"] == []
  rr = cond(by["kinds"]["conditions"], "ResolvedRefs")
  assert (rr["status"], rr["reason"]) == ("False", "InvalidRouteKinds")
  assert by["kinds"]["supportedKinds"] == [
    {"group": gwapi.GROUP, "kind": "TLSRoute"}]
  assert by["nokinds"]["supportedKinds"] == []
  gst = p.gateways["app/gw"]["conditions"]
  assert cond(gst, "Accepted")["status"] == "True"
  assert cond(gst, "Accepted")["reason"] == "ListenersNotValid"
  assert cond(gst, "Programmed")["status"] == "True"
  assert p.gateways["app/gw"]["addresses"] == [
    {"type": "IPAddress", "value": "192.0.2.10"}]
  # Only the ports f serves get a node port.
  assert sorted(p.ports["app/gw"]) == [443, 9443]

def test_mixed_tls_modes_on_one_port_conflict():
  gw = gateway("gw", [listener("t", mode="Terminate"), listener("p")])
  p = run([gw], [])
  for li in p.gateways["app/gw"]["listeners"]:
    acc = cond(li["conditions"], "Accepted")
    assert (acc["status"], acc["reason"]) == ("False", "ProtocolConflict")
    assert cond(li["conditions"], "Conflicted")["status"] == "True"
  assert cond(p.gateways["app/gw"]["conditions"], "Accepted")[
    "status"] == "False"

def test_one_hostname_twice_on_a_port_conflicts():
  gw = gateway("gw", [listener("a", host="x.test"),
                      listener("b", host="x.test"),
                      listener("c", host="y.test")])
  by = {li["name"]: li for li in run([gw], []).gateways["app/gw"][
    "listeners"]}
  assert cond(by["a"]["conditions"], "Conflicted")["reason"] == (
    "HostnameConflict")
  assert cond(by["c"]["conditions"], "Accepted")["status"] == "True"

def test_programmed_waits_for_an_address_and_a_node():
  gw = gateway("gw", [listener("a")])
  p = run([gw], [])
  assert cond(p.gateways["app/gw"]["conditions"], "Programmed")[
    "reason"] == "AddressNotAssigned"
  p = run([gw], [], addresses={"app/gw": ["192.0.2.1"]})
  assert cond(p.gateways["app/gw"]["conditions"], "Programmed")[
    "reason"] == "Pending"

def test_a_gateway_f_serves_no_listener_of_is_not_accepted_nor_waits():
  # HTTP and HTTPS only, as the conformance suite's
  # TLSRouteInvalidNoMatchingListener makes them: not accepted (the
  # suite's GatewayListenerUnsupportedProtocol reads the spec so), no
  # Service and no node port, and Programmed says why, not that an
  # address is on its way.
  for gw in (gateway("gw", [listener("http", port=80, protocol="HTTP")]),
             gateway("gw", [listener("https", protocol="HTTPS")])):
    r = route("r", ["tls.example.com"], [{"name": "one", "port": 443}],
              [parent()])
    p = run([gw], [r])
    gst = p.gateways["app/gw"]["conditions"]
    acc, prog = cond(gst, "Accepted"), cond(gst, "Programmed")
    assert (acc["status"], acc["reason"]) == ("False", "ListenersNotValid")
    assert (prog["status"], prog["reason"]) == ("False", "Invalid")
    assert prog["observedGeneration"] == 3
    assert "app/gw" not in p.ports or not p.ports["app/gw"]
    assert p.document["listeners"] == []
    [li] = p.gateways["app/gw"]["listeners"]
    lacc = cond(li["conditions"], "Accepted")
    assert (lacc["status"], lacc["reason"]) == ("False",
                                                "UnsupportedProtocol")
    assert li["supportedKinds"] == [] and li["attachedRoutes"] == 0
    racc = cond(p.routes["app/r"][0]["conditions"], "Accepted")
    assert (racc["status"], racc["reason"]) == ("False",
                                                "NotAllowedByListeners")

def parent(gw="gw", **kw):
  return dict({"name": gw}, **kw)

def test_a_route_attaches_and_its_status_echoes_the_parent():
  gw = gateway("gw", [listener("a", host="*.example.com")])
  r = route("r", ["abc.example.com"], [{"name": "one", "port": 443}],
            [parent(sectionName="a")])
  p = run([gw], [r])
  [st] = p.routes["app/r"]
  assert st["controllerName"] == gwapi.CONTROLLER
  assert st["parentRef"] == {"group": gwapi.GROUP, "kind": "Gateway",
                             "name": "gw", "namespace": "app",
                             "sectionName": "a"}
  assert cond(st["conditions"], "Accepted")["status"] == "True"
  assert cond(st["conditions"], "Accepted")["observedGeneration"] == 2
  assert cond(st["conditions"], "ResolvedRefs")["status"] == "True"
  [li] = p.gateways["app/gw"]["listeners"]
  assert li["attachedRoutes"] == 1

def test_route_attachment_reasons():
  gw = gateway("gw", [listener("tls", host="*.example.com"),
                      listener("http", port=80, protocol="HTTP")])
  cases = {
    "nosection": ([parent(sectionName="zzz")], ["a.example.com"],
                  "NoMatchingParent"),
    "http": ([parent(sectionName="http")], ["a.example.com"],
             "NotAllowedByListeners"),
    "host": ([parent(sectionName="tls")], ["a.example.org"],
             "NoMatchingListenerHostname"),
    "port": ([parent(port=8443)], ["a.example.com"], "NoMatchingParent"),
  }
  routes = [route(n, hosts, [{"name": "one", "port": 443}], parents)
            for n, (parents, hosts, _r) in cases.items()]
  p = run([gw], routes)
  for n, (_p, _h, reason) in cases.items():
    acc = cond(p.routes[f"app/{n}"][0]["conditions"], "Accepted")
    assert (acc["status"], acc["reason"]) == ("False", reason), n
  assert all(li["attachedRoutes"] == 0
             for li in p.gateways["app/gw"]["listeners"])

def test_a_route_of_another_namespace_needs_the_listener_to_allow_it():
  gw = gateway("gw", [listener("same"),
                      listener("all", port=8443, from_="All"),
                      listener("sel", port=9443, from_="Selector",
                               selector={"matchLabels": {"team": "x"}})])
  routes = [route(f"r-{s}", ["a.test"], [], [parent(namespace="app",
                                                    sectionName=s)],
                  ns="other") for s in ("same", "all", "sel")]
  p = run([gw], routes, namespaces={"other": {"team": "x"}})
  acc = {k: cond(v[0]["conditions"], "Accepted")["status"]
         for k, v in p.routes.items()}
  assert acc == {"other/r-same": "False", "other/r-all": "True",
                 "other/r-sel": "True"}
  p = run([gw], routes, namespaces={"other": {"team": "y"}})
  assert cond(p.routes["other/r-sel"][0]["conditions"], "Accepted")[
    "status"] == "False"

def test_backend_references_resolve_or_say_why():
  gw = gateway("gw", [listener("a")])
  grant = {"metadata": {"name": "g", "namespace": "backends"},
           "spec": {"from": [{"group": gwapi.GROUP, "kind": "TLSRoute",
                              "namespace": "app"}],
                    "to": [{"group": "", "kind": "Service"}]}}
  services = {"app/one": svc("app", "one"),
              "backends/far": svc("backends", "far")}
  cases = {
    "kind": ({"name": "one", "port": 443, "kind": "Pod"}, "InvalidKind"),
    "group": ({"name": "one", "port": 443, "group": "x.io"}, "InvalidKind"),
    "missing": ({"name": "nope", "port": 443}, "BackendNotFound"),
    "nogrant": ({"name": "far", "namespace": "backends", "port": 443},
                "RefNotPermitted"),
  }
  routes = [route(n, ["a.test"], [ref], [parent()])
            for n, (ref, _r) in cases.items()]
  p = run([gw], routes, services=services)
  for n, (_ref, reason) in cases.items():
    st = p.routes[f"app/{n}"][0]
    rr = cond(st["conditions"], "ResolvedRefs")
    assert (rr["status"], rr["reason"]) == ("False", reason), n
    # Still attached: its share of connections fails, not the route.
    assert cond(st["conditions"], "Accepted")["status"] == "True", n
  p = run([gw], routes, grants=[grant], services=services)
  rr = cond(p.routes["app/nogrant"][0]["conditions"], "ResolvedRefs")
  assert rr["status"] == "True"
  # A grant for another kind of route, or another namespace, grants
  # nothing.
  other = {"metadata": grant["metadata"],
           "spec": {"from": [{"group": gwapi.GROUP, "kind": "HTTPRoute",
                              "namespace": "app"}],
                    "to": grant["spec"]["to"]}}
  p = run([gw], routes, grants=[other], services=services)
  assert cond(p.routes["app/nogrant"][0]["conditions"], "ResolvedRefs")[
    "reason"] == "RefNotPermitted"

def test_node_ports_are_kept_and_new_ones_take_the_lowest_free():
  got = gwapi.allocate({"a/x": {443, 8443}, "a/y": {443}},
                       {"a/x": {443: 29005}, "a/gone": {443: 29000}},
                       (29000, 29010))
  assert got == {"a/x": {443: 29005, 8443: 29001}, "a/y": {443: 29002}}
  assert gwapi.allocate({"a/z": {1}}, {"a/q": {1: 29000}}, (29000, 29000)
                        ) == {"a/z": {}}

def test_the_document_orders_listeners_then_routes_by_specificity():
  gw = gateway("gw", [listener("wild", host="*.example.com"),
                      listener("exact", host="abc.example.com")])
  older = route("older", ["*.com"], [{"name": "one", "port": 443}],
                [parent()], ts="2026-01-01T00:00:00Z")
  newer = route("newer", ["*.example.com"], [{"name": "two", "port": 443}],
                [parent()], ts="2026-06-01T00:00:00Z")
  exact = route("exact", ["abc.example.com"], [{"name": "two", "port": 443}],
                [parent(sectionName="exact")])
  slices = [eps("app", "one", ["10.244.1.5"]),
            eps("app", "one", ["fd00::5"], family=6),
            eps("app", "two", ["10.244.2.7", "10.244.2.8"])]
  p = run([gw], [older, newer, exact], slices=slices,
          existing={"app/gw": {443: 29001}})
  [li] = p.document["listeners"]
  assert li["port"] == 29001 and li["name"] == "app/gw:443"
  order = [(e["route"], e["host"]) for e in li["routes"]]
  assert order == [
    # The exact listener first: the route written for that name though
    # newer, then the wildcards narrowed to it by the listener, more
    # specific first, then its reset.
    ("app/exact", "abc.example.com"), ("app/newer", "abc.example.com"),
    ("app/older", "abc.example.com"), ("", "abc.example.com"),
    # The wildcard listener: the more specific wildcard though newer,
    # then the older one (whose *.com became *.example.com), then reset.
    ("app/newer", "*.example.com"), ("app/older", "*.example.com"),
    ("", "*.example.com")]
  assert li["routes"][5]["backends"] == [{"weight": 1, "endpoints": [
    {"address": "10.244.1.5", "port": 8443},
    {"address": "fd00::5", "port": 8443}]}]
  assert li["routes"][0]["backends"][0]["endpoints"] == [
    {"address": "10.244.2.7", "port": 8443},
    {"address": "10.244.2.8", "port": 8443}]

def test_ties_go_to_the_oldest_route_then_by_name():
  gw = gateway("gw", [listener("a")])
  rs = [route(n, ["x.test"], [{"name": "one", "port": 443}], [parent()],
              ts=ts)
        for n, ts in (("b", "2026-01-01T00:00:00Z"),
                      ("a", "2026-01-01T00:00:00Z"),
                      ("c", "2025-01-01T00:00:00Z"))]
  p = run([gw], rs, existing={"app/gw": {443: 29001}})
  assert [e["route"] for e in p.document["listeners"][0]["routes"]] == [
    "app/c", "app/a", "app/b", ""]

def test_weights_unresolved_shares_and_unready_endpoints():
  gw = gateway("gw", [listener("a")])
  r = route("r", ["x.test"], [{"name": "one", "port": 443, "weight": 3},
                              {"name": "two", "port": 443, "weight": 1},
                              {"name": "gone", "port": 443, "weight": 2},
                              {"name": "one", "port": 9999, "weight": 0}],
            [parent()])
  slices = [eps("app", "one", ["10.0.0.1"]),
            eps("app", "two", ["10.0.0.2"], ready=False)]
  p = run([gw], [r], slices=slices, existing={"app/gw": {443: 29001}})
  b = p.document["listeners"][0]["routes"][0]["backends"]
  assert b == [
    {"weight": 3, "endpoints": [{"address": "10.0.0.1", "port": 8443}]},
    # Not ready: no endpoint, so its share resets.
    {"weight": 1, "endpoints": []},
    # Not found: the same.
    {"weight": 2, "endpoints": []},
    # A port the Service has not: none.
    {"weight": 0, "endpoints": []}]

def test_the_service_and_slices_say_the_node_ports():
  gw = gateway("gw", [listener("a")])
  gw["spec"]["infrastructure"] = {"annotations": {"lb.example/x": "1"}}
  body = gwapi.service_body(gw, {443: 29001}, dual=True)
  assert body["metadata"]["name"] == gwapi.service_name("app/gw")
  assert body["metadata"]["ownerReferences"][0]["uid"] == "uid-gw"
  assert body["metadata"]["annotations"] == {"lb.example/x": "1"}
  assert body["metadata"]["labels"][gwapi.LABEL_GATEWAY] == "gw"
  assert body["spec"]["type"] == "LoadBalancer"
  assert "selector" not in body["spec"]
  assert body["spec"]["ipFamilyPolicy"] == "PreferDualStack"
  assert body["spec"]["ports"] == [{"name": "tls-443", "port": 443,
                                    "targetPort": 29001, "protocol": "TCP"}]
  assert gwapi.service_ports(body) == {443: 29001}
  body["metadata"]["uid"] = "svc-uid"
  sl = gwapi.slice_body(body, "node-1", 6, "fd00::1", True)
  assert sl["addressType"] == "IPv6"
  assert sl["ports"] == [{"name": "tls-443", "port": 29001,
                          "protocol": "TCP"}]
  assert sl["endpoints"][0]["conditions"]["ready"] is True
  assert sl["metadata"]["labels"]["kubernetes.io/service-name"] == (
    body["metadata"]["name"])
  assert len(gwapi.service_name("ns/" + "x" * 250)) < 64

def test_transition_times_are_kept_while_a_condition_holds():
  want = {"conditions": [{"type": "Accepted", "status": "True",
                          "reason": "Accepted", "message": "m"}]}
  have = {"conditions": [{"type": "Accepted", "status": "True",
                          "reason": "Accepted", "message": "m",
                          "lastTransitionTime": "then"}]}
  assert gwapi.same_status(want, have)
  out = gwapi.stamp_conditions(want, have, "now")
  assert out["conditions"][0]["lastTransitionTime"] == "then"
  flipped = {"conditions": [dict(want["conditions"][0], status="False")]}
  assert not gwapi.same_status(flipped, have)
  out = gwapi.stamp_conditions(flipped, have, "now")
  assert out["conditions"][0]["lastTransitionTime"] == "now"

# -- spec.addresses ----------------------------------------------------------

def with_addresses(gw, *entries):
  return dict(gw, spec=dict(gw["spec"], addresses=list(entries)))

def test_spec_addresses_are_read_as_the_gateway_api_types_them():
  gw = with_addresses(
    gateway("gw", [listener("a")]),
    {"value": "192.0.2.10"},
    {"type": "IPAddress", "value": "2001:db8::10"},
    {"type": "IPAddress", "value": "192.0.2.11"},
    {"type": "IPAddress"},
    {"type": "Hostname", "value": "gw.example.com"},
    {"type": "test/fake-invalid-type", "value": "x"},
    {"value": "192.0.2.12", "routability": "Cluster"},
    {"value": "not-an-ip"})
  r = gwapi.address_request(gw, {4, 6})
  assert [str(ip) for ip in r.ips] == ["192.0.2.10", "2001:db8::10"]
  assert r.families == (4, 6)
  assert len(r.unsupported) == 3
  assert "Hostname" in r.unsupported[0]
  assert "test/fake-invalid-type" in r.unsupported[1]
  assert "routability" in r.unsupported[2]
  assert len(r.unusable) == 2
  assert "192.0.2.11" in r.unusable[0] and "192.0.2.10" in r.unusable[0]
  assert "not-an-ip" in r.unusable[1]
  # A family the cluster has not.
  r = gwapi.address_request(gw, {4})
  assert [str(ip) for ip in r.ips] == ["192.0.2.10"]
  assert any("no IPv6" in m for m in r.unusable)
  assert gwapi.address_request(gateway("gw", [])) == gwapi.AddressRequest()

def test_the_conformance_suite_s_static_addresses_in_its_three_steps():
  # GatewayStaticAddresses: an address of a type f does not take, one it
  # cannot use, one it can; the suite removes them one at a time.
  invalid = {"type": "test/fake-invalid-type", "value": "fake address"}
  unusable = {"type": "IPAddress", "value": "198.51.100.1"}
  usable = {"type": "IPAddress", "value": "192.0.2.10"}
  base = gateway("gw", [listener("a")])
  gw = with_addresses(base, invalid, unusable, usable)
  p = run([gw], [], addresses={"app/gw": ["192.0.2.10"]},
          ready={"app/gw": 2})
  st = p.gateways["app/gw"]["conditions"]
  acc = cond(st, "Accepted")
  assert (acc["status"], acc["reason"]) == ("False", "UnsupportedAddress")
  assert "test/fake-invalid-type" in acc["message"]
  assert cond(st, "Programmed")["status"] == "False"
  # Not accepted: no Service.
  assert "app/gw" not in p.ports
  # The unusable address is the IPv4 one asked first; f's allocator
  # says it is in no pool.
  gw = with_addresses(base, unusable, usable)
  pending = {"app/gw": ("AddressNotInPool", "198.51.100.1 is in no "
                        "LoadBalancerPool this Service may use")}
  p = gwapi.plan([CLASS], [gw], [], [], {}, [], {}, {}, {}, {},
                 lb_pending=pending)
  st = p.gateways["app/gw"]["conditions"]
  acc, prog = cond(st, "Accepted"), cond(st, "Programmed")
  assert (acc["status"], acc["reason"]) == ("True", "Accepted")
  assert (prog["status"], prog["reason"]) == ("False", "AddressNotUsable")
  # Both reasons: the allocator's for the first, f's for the second.
  assert prog["message"].startswith(
    "spec.addresses: 198.51.100.1 is in no LoadBalancerPool")
  assert "192.0.2.10: a Gateway of f's gets one IPv4" in prog["message"]
  assert [str(ip) for ip in p.requests["app/gw"].ips] == ["198.51.100.1"]
  assert sorted(p.ports["app/gw"]) == [443]
  # The usable one alone: programmed, with it as the one address.
  gw = with_addresses(base, usable)
  p = run([gw], [], addresses={"app/gw": ["192.0.2.10"]},
          ready={"app/gw": 2})
  st = p.gateways["app/gw"]
  assert cond(st["conditions"], "Programmed")["status"] == "True"
  assert st["addresses"] == [{"type": "IPAddress", "value": "192.0.2.10"}]
  [li] = st["listeners"]
  assert cond(li["conditions"], "Programmed")["status"] == "True"

def test_an_unsupported_address_is_said_before_the_listeners():
  gw = with_addresses(
    gateway("gw", [listener("http", port=80, protocol="HTTP")]),
    {"type": "Hostname", "value": "gw.example.com"})
  acc = cond(run([gw], []).gateways["app/gw"]["conditions"], "Accepted")
  assert acc["reason"] == "UnsupportedAddress"

def test_an_address_asked_and_not_given_yet_waits_and_says_what_it_has():
  gw = with_addresses(gateway("gw", [listener("a")]),
                      {"value": "2001:db8::0010"})
  p = run([gw], [], addresses={"app/gw": ["192.0.2.99"]},
          ready={"app/gw": 1})
  prog = cond(p.gateways["app/gw"]["conditions"], "Programmed")
  assert (prog["status"], prog["reason"]) == ("False", "AddressNotAssigned")
  assert "2001:db8::10" in prog["message"]
  assert "192.0.2.99" in prog["message"]
  [li] = p.gateways["app/gw"]["listeners"]
  assert cond(li["conditions"], "Programmed")["reason"] == "Pending"
  # Given, written another way by the load balancer: programmed.
  p = run([gw], [], addresses={"app/gw": ["2001:db8:0::10"]},
          ready={"app/gw": 1})
  assert cond(p.gateways["app/gw"]["conditions"], "Programmed")[
    "status"] == "True"

def test_a_pool_with_no_room_is_waited_for_and_said():
  gw = gateway("gw", [listener("a")])
  p = gwapi.plan([CLASS], [gw], [], [], {}, [], {}, {}, {}, {},
                 lb_pending={"app/gw": ("NoAddressAvailable",
                                        "no IPv4 address is free in lan")})
  prog = cond(p.gateways["app/gw"]["conditions"], "Programmed")
  assert prog["reason"] == "AddressNotAssigned"
  assert "no IPv4 address is free in lan" in prog["message"]

def test_the_service_asks_for_the_addresses_and_has_their_families_alone():
  infra = {"annotations": {"f.einheit.dev/lb-address": "192.0.2.50",
                           "x/y": "z"}}
  gw = gateway("gw", [listener("a")])
  gw["spec"]["infrastructure"] = infra
  # The infrastructure annotation asks while spec.addresses does not.
  body = gwapi.service_body(gw, {443: 29000}, dual=True)
  assert body["metadata"]["annotations"] == infra["annotations"]
  assert body["spec"]["ipFamilyPolicy"] == "PreferDualStack"
  assert "ipFamilies" not in body["spec"]
  # spec.addresses wins.
  gw = with_addresses(gw, {"value": "2001:db8::10"})
  body = gwapi.service_body(gw, {443: 29000}, dual=True,
                            request=gwapi.address_request(gw))
  assert body["metadata"]["annotations"] == {
    "f.einheit.dev/lb-address": "2001:db8::10", "x/y": "z"}
  assert body["spec"]["ipFamilyPolicy"] == "SingleStack"
  assert body["spec"]["ipFamilies"] == ["IPv6"]
  gw = with_addresses(gw, {"value": "2001:db8::10"},
                      {"value": "192.0.2.10"})
  body = gwapi.service_body(gw, {443: 29000}, dual=True,
                            request=gwapi.address_request(gw))
  assert body["metadata"]["annotations"]["f.einheit.dev/lb-address"] == (
    "2001:db8::10,192.0.2.10")
  assert body["spec"]["ipFamilyPolicy"] == "RequireDualStack"
  assert body["spec"]["ipFamilies"] == ["IPv6", "IPv4"]
  # A single-stack cluster's Service without a request says nothing.
  body = gwapi.service_body(gateway("gw", []), {443: 29000}, dual=False)
  assert "ipFamilyPolicy" not in body["spec"]

def test_a_family_patch_sets_what_changed_and_drops_the_second_clusterip():
  have = {"ipFamilyPolicy": "PreferDualStack",
          "ipFamilies": ["IPv4", "IPv6"],
          "clusterIPs": ["10.96.0.5", "fd00::5"]}
  assert gwapi.family_patch({"ipFamilyPolicy": "SingleStack",
                             "ipFamilies": ["IPv4"]}, have) == {
    "ipFamilyPolicy": "SingleStack", "ipFamilies": ["IPv4"],
    "clusterIPs": ["10.96.0.5"]}
  one = {"ipFamilyPolicy": "SingleStack", "ipFamilies": ["IPv4"],
         "clusterIPs": ["10.96.0.5"]}
  assert gwapi.family_patch({"ipFamilyPolicy": "PreferDualStack"},
                            one) == {"ipFamilyPolicy": "PreferDualStack"}
  assert gwapi.family_patch({"ipFamilyPolicy": "RequireDualStack",
                             "ipFamilies": ["IPv4", "IPv6"]}, one) == {
    "ipFamilyPolicy": "RequireDualStack", "ipFamilies": ["IPv4", "IPv6"]}
  assert gwapi.family_patch({}, have) == {}
