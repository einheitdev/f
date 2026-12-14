"""The map-sharing invariants (v0.4 § 6.2).

A map that is private per zone but pinned under a bundle-global name
has been found three times. Two of the three were omissions: nobody
misunderstood the problem, they just added a map and did not think
about sharing, and the old emitter treated silence as "share it".

So the emitter now refuses to emit a map whose sharing nobody
declared, and refuses to emit a bundle in which one pinned name is
declared two different ways. These tests hold both refusals down, and
the first of them — `test_unclassified_map_fails_the_build` — is the
regression test for the omission mode itself.

Every simulated defect here is injected as the DEFECT, not as the
error: the tests make the emitter produce the bad artifact and assert
the compile stops, rather than asserting that a checker was called.
"""
import dataclasses

import pytest

from fwl import analyzer, emitter, parser
from fwl.errors import FwlException

ZL = "zone a = [e0]\nzone b = [e1]\n"

# Two zones that differ in every count a map could be sized from:
# rules, counters, and geoip call sites. A map whose shape comes from
# one zone's analysis diverges here rather than agreeing by luck.
_ASYMMETRIC = (
  ZL
  + "@xdp(a)\n"
    "count a_one\ncount a_two\n"
    "log(sample=4) if pkt.proto == udp\n"
    "drop if pkt.proto == icmp\n"
    "allow\n"
    "@xdp(b)\n"
    "count b_only\n"
    "log(sample=8) if pkt.proto == tcp\n"
    "redirect to a\n"
)

# A new map declaration, exactly as an author would write one at a
# declaration site — and exactly as the two omissions reached the tree.
_NEW_MAP = (
  "struct {\n"
  "  __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);\n"
  "  __type(key, __u32);\n"
  "  __type(value, __u64);\n"
  "  __uint(max_entries, 8);\n"
  "} fwl_synflood SEC(\".maps\");\n"
)

# The same map written by an author who copied a bundle-shared
# declaration, pinning attribute and all. This is the shape that
# aliased silently: one name, one kernel map, every zone's slot 0 the
# same cell.
_NEW_MAP_PINNED = _NEW_MAP.replace(
  "  __uint(max_entries, 8);\n",
  "  __uint(max_entries, 8);\n"
  "  __uint(pinning, LIBBPF_PIN_BY_NAME);\n",
)


def _analyze(text):
  return analyzer.analyze(parser.parse(text))


def _inject(monkeypatch, decl):
  """Make the emitter declare `decl` in every zone object it emits.

  Hooks the geoip block, which every zone source concatenates and
  which is empty for a policy without geoip() — so the injected text
  is the only change to the output.
  """
  monkeypatch.setattr(
    emitter, "_emit_geoip_maps_and_helpers",
    lambda program, names: decl,
  )


# --------------------------------------------------------------------
def _zone(program, name):
  """`program` with only zone `name`'s block, as a case's object is
  emitted."""
  zp = next(z for z in program.programs if z.zone_name == name)
  return dataclasses.replace(program, programs=[zp])


class TestOmission:
  """Layer 1: a map nobody classified must not reach the kernel."""

  @pytest.mark.parametrize("decl", [_NEW_MAP, _NEW_MAP_PINNED])
  def test_unclassified_map_fails_the_build(self, monkeypatch, decl):
    # THE regression test. Before this invariant existed, a new map
    # declaration compiled: pinned, it took a bundle-global name and
    # aliased across every zone in silence; unpinned, it quietly
    # became per-object state. Which one you got depended on nothing
    # but the declaration the author happened to copy. Now neither
    # compiles until somebody says which it is.
    _inject(monkeypatch, decl)
    with pytest.raises(FwlException) as excinfo:
      emitter.emit_bundle(_analyze(_ASYMMETRIC))
    assert "fwl_synflood" in str(excinfo.value)
    assert "sharing scope" in str(excinfo.value)

  def test_unclassified_map_fails_single_object_emission_too(
    self, monkeypatch
  ):
    # Nothing is pinned in a single object, so this map could not
    # alias yet — but the same source becomes a zone object the moment
    # a second @xdp block is added, and the classification is what
    # decides what happens then. Catch it at the earliest compile.
    _inject(monkeypatch, _NEW_MAP)
    with pytest.raises(FwlException, match="fwl_synflood"):
      emitter.emit(_analyze("@xdp(e0)\ndrop\n"))

  def test_error_says_what_to_do(self, monkeypatch):
    # An error that names the map but not the fix sends the next
    # author looking for the checker instead of the registry.
    _inject(monkeypatch, _NEW_MAP)
    with pytest.raises(FwlException) as excinfo:
      emitter.emit(_analyze("@xdp(e0)\ndrop\n"))
    message = str(excinfo.value)
    assert "_MAP_KINDS" in message
    assert "SHARED" in message and "PRIVATE" in message

  def test_asking_for_an_unregistered_name_fails(self):
    # The other half of the same rule: a declaration site that asks
    # MapNames for a name gets the error before any C exists.
    with pytest.raises(FwlException, match="fwl_synflood"):
      emitter.MapNames("a").qualified("fwl_synflood")

  def test_registry_has_no_dead_rows(self):
    # Every row in the registry describes a map the emitter can really
    # produce. A row nobody matches is a row that has stopped
    # describing the code, and the next reader will trust it anyway.
    # Single-object emission is used because it leaves the base names
    # in place, which is what the registry is keyed on.
    sources = [
      # A unit reading flow.<field> emits the per-flow record map.
      emitter.emit(_analyze(
        ZL
        + "@xdp(a)\n"
          "drop if pkt.ttl != flow.ttl\n"
          "@xdp(b)\n"
          "allow\n"
      )),
      # A table rules WRITE emits `fwl_lrn_<id>`, a different registry
      # row from the fed `fwl_tbl_<id>` because the two are adopted
      # differently across a reload.
      emitter.emit(_analyze(
        'table learned {\n'
        '  kind = ipv4\n'
        '  max = 4096\n'
        '  ttl = 60\n'
        '}\n'
        + ZL
        + "@xdp(a)\n"
          "remember pkt.src_ip in learned\n"
          "drop if pkt.dst_ip in learned\n"
          "@xdp(b)\n"
          "allow\n"
      )),
      emitter.emit(_analyze(
        'table blocked {\n'
        '  kind = cidr4\n'
        '  max = 4096\n'
        '  source = "blocked.txt"\n'
        '}\n'
        + ZL
        + "@xdp(a)\n"
          "count a_one\n"
          "drop if pkt.src_ip in blocked\n"
          "log(sample=4) if pkt.proto == udp\n"
          "drop if pkt.src_ip in geoip(RU)\n"
          "drop limited by rate_limit(3, per=src_ip)\n"
          "drop limited by rate_limit(7, per=src_ip, scope=global)\n"
          "allow if conntrack(pkt).state == established\n"
          "masquerade\n"
          "redirect to b\n"
          "@xdp(b)\n"
          "allow\n"
      )),
      # `conntrack6` exists only in a unit that reads conntrack state
      # and parses IPv6.
      emitter.emit(_analyze(
        "@xdp(e0)\n"
        "allow if conntrack(pkt).state == established\n"
        "allow if pkt.src_ip6 in 2001:db8::/32\n"
        "default drop\n"
      )),
      # The pipeline maps exist only in a split object (v0.4 § 6.6).
      emitter.emit(_analyze(
        "@xdp(e0)\n"
        + "".join(
          f"drop if pkt.src_ip == 10.0.0.{i} and pkt.proto == tcp "
          f"and pkt.dst_port == {1000 + i}\n"
          for i in range(60)
        )
        + "default allow\n"
      ), split=True),
      # A Tier 2 body is a program shape the Tier 1 source above
      # cannot also be (rule sequence xor def), so the Tier 2
      # rate_limit bucket needs its own emission or its row reads as
      # dead.
      emitter.emit(_analyze(
        "@xdp(e0)\n"
        "\n"
        "def firewall(pkt):\n"
        "  if pkt.proto == tcp and pkt.src_ip in 0.0.0.0/0:\n"
        "    if rate_limit(3, per=src_ip):\n"
        "      drop\n"
        "  allow\n"
      )),
      # The egress tracker is a bundle object rather than a zone one,
      # so single-object emission never reaches its maps. Left out, the
      # `fwl_egress_stats` row would read as dead — and a rule that
      # cries wolf about a live row is one somebody switches off.
      emitter.emit_egress_tracker(),
      # The drop events' ring, window and tally exist only in an
      # object of a zone with `drop_events`.
      emitter.emit(_analyze(
        "endpoints pods { drop_events = on source_check = off }\n"
        "@tc_ingress(pods)\n"
        "default drop\n"
      )),
      # The verdict counters exist only in an object of a zone with
      # `stats`.
      # The window of a `reject`'s answers exists only in an object
      # that has one.
      emitter.emit(_analyze(
        "@xdp(eth0)\n"
        "reject if pkt.proto == tcp\n"
        "default allow\n"
      )),
      emitter.emit(_analyze(
        "zone wan = [wan0] { stats = on }\n"
        "@xdp(wan)\n"
        "default drop\n"
      )),
      # The flow records' ring, window, tally and, with Services, the
      # frontend lookup's key slot exist only in a tc object of a zone
      # with `flow_records`.
      emitter.emit(_analyze(
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        "endpoints pods { services = s flow_records = on "
        "source_check = off }\n"
        "@tc_ingress(pods)\n"
        "allow if conntrack(pkt).state == established\n"
        "default allow\n"
      )),
      # The endpoint map exists only in a tc object that reads
      # `pkt.endpoint` (IV-A4).
      emitter.emit(_analyze(
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "allow if pkt.endpoint == 7\n"
        "default drop\n"
      )),
      # A policy table's pair lookup builds its key in `fwl_pair_key`.
      emitter.emit(_analyze(
        'table pol {\n  kind = policy\n  max = 8\n'
        '  source = "p.txt"\n}\n'
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "allow if (pkt.endpoint, pkt.endpoint) in pol\n"
        "default drop\n"
      )),
      # A DNS-observed table's learned map and the parse's scratch
      # exist only in a tc object that observes into one or reads it.
      emitter.emit(_analyze(
        'table n {\n  kind = fqdn\n  max = 8\n  source = "n.txt"\n}\n'
        'table r {\n  kind = dns\n  names = n\n  max = 8\n'
        '  ttl = 60\n}\n'
        "endpoints pods\n"
        "@tc_egress(pods)\n"
        "observe dns_responses into r if pkt.src_ip in [10.0.0.1/32]\n"
        "allow if ident(pkt.src_ip, r) == 1\n"
        "default drop\n"
      )),
      # And a gateway's, keyed by client, in an @xdp object.
      emitter.emit(_analyze(
        'table n {\n  kind = fqdn\n  max = 8\n  source = "n.txt"\n}\n'
        'table r {\n  kind = dns\n  names = n\n  max = 8\n'
        '  ttl = 60\n}\n'
        "@xdp(wan)\n"
        "observe dns_responses into r if pkt.src_ip in [10.0.0.1/32]\n"
        "drop if ident(pkt.src_ip, r) == 1\n"
        "allow\n"
      )),
      # The endpoint address maps and the delivery tally exist only in
      # a tc object that delivers to an endpoint (IV-A3).
      emitter.emit(_analyze(
        "endpoints pods\n"
        "@tc_ingress(pods)\n"
        "redirect to pods\n"
      )),
      # The Services maps exist only in a tc object of a zone that
      # names `services`.
      emitter.emit(_analyze(
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        "endpoints pods { services = s }\n"
        "@tc_ingress(pods)\n"
        "allow\n"
      )),
      # The tunnel's tally exists only in a tc object of a tunnel zone.
      emitter.emit(_analyze(
        'table n {\n  kind = cidr4\n  value = ipv4\n  max = 8\n'
        '  source = "n.txt"\n}\n'
        "endpoints t { tunnel = n }\n"
        "@tc_egress(t)\n"
        "allow\n"
      )),
      # The masquerade's tally exists only in a tc object of a zone
      # that translates sources.
      emitter.emit(_analyze(
        'table c {\n  kind = cidr4\n  max = 8\n  source = "c.txt"\n}\n'
        "endpoints up { source_check = off masquerade = c }\n"
        "@tc_egress(up)\n"
        "allow\n"
      )),
      # The IPv6 tc NAT's maps exist only in a zone that translates
      # IPv6.
      emitter.emit(_analyze(
        'table c6 {\n  kind = cidr6\n  max = 8\n  source = "c6.txt"\n}\n'
        "endpoints up { source_check = off masquerade6 = c6 }\n"
        "@tc_egress(up)\n"
        "allow\n"
      )),
      # The IPv6 Services maps (and the IPv6 socket maps) exist only
      # where the zone names `services6`.
      emitter.emit_socket_object(_analyze(
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        'table s6 {\n  kind = service6\n  max = 8\n  backends = b6\n'
        '  source = "s6.txt"\n}\n'
        'table b6 {\n  kind = backend6\n  max = 8\n  source = "b6.txt"\n'
        '}\n'
        "endpoints pods { services = s services6 = s6 sockets = host }\n"
        "@tc_ingress(pods)\n"
        "allow\n"
      )),
      # The affinity state exists only where a frontend table names an
      # affinity table, per family.
      emitter.emit_socket_object(_analyze(
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  affinity = a\n  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        'table a {\n  kind = affinity\n  max = 8\n  source = "a.txt"\n}\n'
        'table s6 {\n  kind = service6\n  max = 8\n  backends = b6\n'
        '  affinity = a\n  source = "s6.txt"\n}\n'
        'table b6 {\n  kind = backend6\n  max = 8\n  source = "b6.txt"\n'
        '}\n'
        "endpoints pods { services = s services6 = s6 sockets = host }\n"
        "@tc_ingress(pods)\n"
        "allow\n"
      )),
      # Direct server return's tally exists only in the ingress object
      # of a zone with `dsr`.
      emitter.emit(_zone(_analyze(
        'table d {\n  kind = cidr4\n  max = 8\n  source = "d.txt"\n}\n'
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        "endpoints uplink { services = s source_check = off "
        "snat_remote = on dsr = d }\n"
        "@tc_ingress(uplink)\n"
        "allow\n"
      ), "uplink")),
      # The XDP NodePort object's scratch words and tally exist only in
      # a zone's XDP object (`accelerate = xdp`).
      _accel_source(),
      # The handoff tally exists only in a handoff zone's object.
      emitter.emit(_zone(_analyze(
        'table c {\n  kind = cidr4\n  max = 8\n  source = "c.txt"\n}\n'
        "endpoints uplink { source_check = off masquerade = c }\n"
        "endpoints wg { handoff = uplink }\n"
        "@tc_ingress(uplink)\n"
        "allow\n"
      ), "wg")),
      # The Layer 7 park's rings, heartbeat, tally and scratch exist
      # only in a unit with a park, which no syntax makes yet
      # (LAYER7_PHASE1.md milestone 1): one is built from the AST.
      emitter.emit(_with_l7_park(_analyze("@xdp(lan)\nallow\n"))),
      # And its tc ingress companion's buffer (milestone 7).
      emitter.emit_l7_companion("lan", pinned=False),
      # And the link guard's last refusal.
      emitter.emit_l7_guard(pinned=False),
      # And `proxy to`'s sk_lookup program, with its listener map.
      emitter.emit_l7_lookup(pinned=False),
      # The socket maps exist only in the socket object of a bundle
      # whose Services zone has `sockets = host`.
      emitter.emit_socket_object(_analyze(
        'table s {\n  kind = service\n  max = 8\n  backends = b\n'
        '  source = "s.txt"\n}\n'
        'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
        "endpoints pods { services = s sockets = host }\n"
        "@tc_ingress(pods)\n"
        "allow\n"
      )),
    ]
    matched: set[str] = set()
    for src in sources:
      for decl in emitter._scan_map_decls(src):
        kind = emitter._map_kind(decl.name)
        assert kind is not None, decl.name
        matched.add(kind.base)
    assert matched == {k.base for k in emitter._MAP_KINDS}


def _with_l7_park(prog):
  """`prog` with a Layer 7 park before its first block's rules."""
  import dataclasses
  from fwl import ast
  hold = _analyze("@xdp(x)\nallow if pkt.proto == tcp and "
                  "pkt.dst_port == 443\n").programs[0].rules[0].condition
  zp = dataclasses.replace(prog.programs[0],
                           l7_park=ast.L7Park(position=0, hold=hold))
  return dataclasses.replace(prog, programs=[zp] + prog.programs[1:])


# --------------------------------------------------------------------
class TestMisclassification:
  """Layer 2: one pinned name must be one map, declared one way."""

  def test_shared_map_sized_per_zone_fails_the_compile(
    self, monkeypatch
  ):
    # The misjudgement half: a map correctly declared SHARED, but
    # sized from the emitting zone's own analysis. libbpf would reject
    # the second object with -EINVAL at load; the bundle is visibly
    # inconsistent at compile time, so it stops here.
    real = emitter._emit_rl_maps

    def per_zone_sized(program, names, pinned_shared=False):
      return real(program, names, pinned_shared).replace(
        f"max_entries, {emitter._RL_MAX_ENTRIES}",
        f"max_entries, {100 * len(program.rules)}",
      )

    monkeypatch.setattr(emitter, "_emit_rl_maps", per_zone_sized)
    src = (
      ZL
      + "@xdp(a)\n"
        "drop if pkt.proto == icmp\n"
        "drop limited by rate_limit(7, per=src_ip, scope=global)\n"
        "allow\n"
        "@xdp(b)\n"
        "drop limited by rate_limit(7, per=src_ip, scope=global)\n"
        "allow\n"
    )
    with pytest.raises(FwlException) as excinfo:
      emitter.emit_bundle(_analyze(src))
    message = str(excinfo.value)
    # The map, both zones, and the values they disagree on.
    assert "fwl_rl_g0" in message
    assert "'a'" in message and "'b'" in message
    assert "max_entries=300" in message and "max_entries=200" in message

  def test_agreeing_shapes_are_accepted(self):
    # The invariant must not reject the legitimate case it exists to
    # protect: two zones declaring one global bucket identically.
    files = emitter.emit_bundle(_analyze(
      ZL
      + "@xdp(a)\n"
        "drop if pkt.proto == icmp\n"
        "drop limited by rate_limit(7, per=src_ip, scope=global)\n"
        "allow\n"
        "@xdp(b)\n"
        "drop limited by rate_limit(7, per=src_ip, scope=global)\n"
        "allow\n"
    ))
    a = files["a.bpf.c"]
    b = files["b.bpf.c"]
    assert "} fwl_rl_g0 SEC" in a and "} fwl_rl_g0 SEC" in b


def _accel_source():
  """An uplink zone's XDP NodePort object (fwl/fwl/accel.py)."""
  from fwl import accel
  program = _analyze(
    'table s {\n  kind = service\n  max = 8\n  backends = b\n'
    '  source = "s.txt"\n}\n'
    'table b {\n  kind = backend\n  max = 8\n  source = "b.txt"\n}\n'
    "endpoints uplink { services = s source_check = off "
    "snat_remote = on accelerate = xdp }\n"
    "@tc_ingress(uplink)\n"
    "allow\n")
  return accel.emit_object(program, program.endpoints[0])


# --------------------------------------------------------------------
class TestScopeIsHonoured:
  """The rest of layer 1: a scope also constrains name and pinning."""

  def test_private_map_under_a_global_name_fails(self, monkeypatch):
    # This IS the historical defect (4ec4ec4), reintroduced: the
    # counter map declared with its bundle-global name in a bundle.
    # The two zones here have different counter counts, so the old
    # loud failure would be -EINVAL at load; equalize them and it
    # would be silent. Either way the compile now refuses.
    monkeypatch.setattr(
      emitter, "_COUNTER_MAP_DECL_TEMPLATE",
      emitter._COUNTER_MAP_DECL_TEMPLATE.replace("{name}", "fwl_counters"),
    )
    with pytest.raises(FwlException) as excinfo:
      emitter.emit_bundle(_analyze(_ASYMMETRIC))
    message = str(excinfo.value)
    assert "fwl_counters" in message
    assert "PRIVATE" in message

  def test_the_masquerade_source_under_a_global_name_fails(
      self, monkeypatch):
    """The half-fix, and it must not compile.

    The registry says `fwl_nat_cfg` is PRIVATE; the declaration takes
    its name from `MapNames` so the registry decides it. Hardcoding the
    bundle-global name back into the template — the change that would
    silently undo all of this, since the SHAPE is identical in every
    zone and `_check_bundle_pinned_maps` therefore sees nothing wrong —
    fails the compile instead, naming the map and the zone.

    This is the same guard `_check_map_scopes` rule (2) has always had
    for the counters; what is new is that a map can need it on grounds
    of its CONTENTS rather than its shape.
    """
    monkeypatch.setattr(
      emitter, "_NAT_CFG_DECL_TEMPLATE",
      emitter._NAT_CFG_DECL_TEMPLATE.replace("{name}", "fwl_nat_cfg"),
    )
    source = (
      "zone ina = [e0]\n"
      "zone wan = [e1]\n"
      "@xdp(ina)\nmasquerade\nredirect to wan\n"
      "@xdp(wan)\nredirect to ina\n"
    )
    with pytest.raises(FwlException) as excinfo:
      emitter.emit_bundle(_analyze(source))
    message = str(excinfo.value)
    assert "fwl_nat_cfg" in message
    assert "PRIVATE" in message

  def test_object_private_map_may_not_be_pinned(self, monkeypatch):
    # fwl_scratch and fwl_stages are this object's own transients.
    # Pinning them by name would cross-wire two split zones' pipelines
    # — the one failure in this family that would not just report
    # wrong numbers but run the wrong program.
    monkeypatch.setattr(
      emitter, "_SCRATCH_MAP_DECL_TEMPLATE",
      emitter._SCRATCH_MAP_DECL_TEMPLATE.replace(
        "  __uint(max_entries, 1);",
        "  __uint(max_entries, 1);\n"
        "  __uint(pinning, LIBBPF_PIN_BY_NAME);",
      ),
    )
    with pytest.raises(FwlException) as excinfo:
      emitter.emit(_analyze(
        "@xdp(e0)\n"
        + "".join(
          f"drop if pkt.src_ip == 10.0.0.{i} and pkt.proto == tcp "
          f"and pkt.dst_port == {1000 + i}\n"
          for i in range(60)
        )
        + "default allow\n"
      ), split=True)
    assert "fwl_scratch" in str(excinfo.value)
    assert "object-private" in str(excinfo.value)

  def test_shared_map_must_be_pinned_in_a_bundle(self, monkeypatch):
    # The mirror-image bug: state declared bundle-wide but emitted
    # without LIBBPF_PIN_BY_NAME, so each object quietly gets its own
    # copy and cross-zone conntrack stops working.
    monkeypatch.setattr(emitter, "_maybe_pin", lambda decl, pinned: decl)
    with pytest.raises(FwlException) as excinfo:
      emitter.emit_bundle(_analyze(
        ZL
        + "@xdp(a)\nallow if conntrack(pkt).state == established\ndrop\n"
          "@xdp(b)\nallow\n"
      ))
    message = str(excinfo.value)
    assert "conntrack" in message
    assert "SHARED" in message


# --------------------------------------------------------------------
class TestDeclaredScopes:
  """What the registry says about the maps that exist today."""

  def test_rate_limit_global_bucket_is_shared(self):
    # v0.4 § 6.7 added the first deliberately bundle-shared map since
    # the audit. It belongs on the shared side: the budget is
    # bundle-wide by declaration and the map is sized from a constant.
    kind = emitter._map_kind("fwl_rl_g0")
    assert kind is not None
    assert kind.scope is emitter.MapScope.SHARED
    assert kind.private_name is None

  def test_zone_scoped_rate_limit_bucket_is_private(self):
    kind = emitter._map_kind("fwl_rl_map_3")
    assert kind is not None
    assert kind.scope is emitter.MapScope.PRIVATE
    assert emitter.MapNames("a").rate_limit(
      _analyze(
        "@xdp(e0)\n"
        "drop limited by rate_limit(5, per=src_ip)\n"
        "default allow\n"
      ).programs[0].rules[0].modifier, 0
    ) == "fwl_rl_a_0"

  def test_counters_and_log_sample_are_private(self):
    for base in ("fwl_counters", "fwl_log_sample"):
      kind = emitter._map_kind(base)
      assert kind is not None
      assert kind.scope is emitter.MapScope.PRIVATE
      assert kind.private_name is not None

  def test_cross_zone_state_is_shared(self):
    for base in ("conntrack", "fwl_nat", "fwl_log_events"):
      kind = emitter._map_kind(base)
      assert kind is not None
      assert kind.scope is emitter.MapScope.SHARED

  def test_the_masquerade_source_is_private_though_its_shape_is_not(self):
    """The third ground for PRIVATE, and the one no check could see.

    `fwl_nat_cfg` holds "the masquerade source address" — the address
    of the zone THIS zone redirects to. Nothing makes two masquerading
    zones redirect to the same place: `deploy/firstboot` gives every
    non-uplink zone its own `masquerade` + `redirect to <uplink>`, and
    a box with two uplinks names two. Under the bundle-global name it
    was one kernel map with one slot 0, written once per masquerading
    zone by `fd`, so the LAST zone loaded decided what every
    masquerading program in the bundle translated to.

    What makes this row different from the devmap's is that its SHAPE
    is genuinely bundle-wide — one slot, one __u32, sized from a
    constant — so `_check_bundle_pinned_maps` sees every zone declaring
    it identically and has nothing to object to. The declarations agree
    perfectly and the map is still wrong; only the scope decision can
    say so.
    """
    kind = emitter._map_kind("fwl_nat_cfg")
    assert kind is not None
    assert kind.scope is emitter.MapScope.PRIVATE
    assert kind.private_name == "fwl_nat_cfg_{zone}"
    assert emitter.MapNames("ina").nat_cfg() == "fwl_nat_cfg_ina"
    assert emitter.MapNames("inb").nat_cfg() == "fwl_nat_cfg_inb"

  def test_two_masquerading_zones_get_two_kernel_maps(self):
    """The defect, put to the compiler rather than to a docstring.

    Two inside zones, two DIFFERENT uplinks. Each object must declare a
    map of its own and read that one — a bundle in which both name
    `fwl_nat_cfg` is the bug: it loads, attaches, and translates both
    zones to whichever address `fd` wrote last.
    """
    source = (
      "zone ina = [e0]\n"
      "zone inb = [e1]\n"
      "zone wan1 = [e2]\n"
      "zone wan2 = [e3]\n"
      "@xdp(ina)\nmasquerade\nredirect to wan1\n"
      "@xdp(inb)\nmasquerade\nredirect to wan2\n"
      "@xdp(wan1)\nredirect to ina\n"
      "@xdp(wan2)\nredirect to inb\n"
    )
    files = emitter.emit_bundle(_analyze(source))
    for zone in ("ina", "inb", "wan1", "wan2"):
      src = files[f"{zone}.bpf.c"]
      assert f'}} fwl_nat_cfg_{zone} SEC(".maps");' in src
      assert '} fwl_nat_cfg SEC(".maps");' not in src
      # And the program reads the one it declared. A rename that left
      # the helper reading a neighbour's map would not compile, but it
      # would also not be caught by anything that only greps the
      # declarations.
      assert f"bpf_map_lookup_elem(&fwl_nat_cfg_{zone}, &k)" in src

  def test_a_devmap_is_private_because_it_cannot_be_shared(self):
    """The one row where the two questions come apart.

    A devmap's CONTENTS are bundle-wide — every zone redirecting to
    `<dest>` wants the same ifindexes — and that is why the row said
    SHARED. But MapScope answers a narrower question: may two zone
    objects land on one kernel map? For a devmap the kernel says no.
    `dev_map_alloc` forces BPF_F_RDONLY_PROG, libbpf's pin-reuse check
    compares the pinned map's flags (128) against the object's declared
    `map_flags` (0), and the second object to declare a pinned
    `fwl_devmap_<dest>` fails to load — which is every gateway with two
    inside zones behind one uplink. Declaring the flag fails earlier
    still: DEV_CREATE_FLAG_MASK excludes it and creation returns
    -EINVAL.

    So it is PRIVATE with no zone-qualified name, like fwl_scratch: the
    object boundary isolates it, and `fd` fills each object's own copy
    from the manifest's `redirects_to`.
    """
    kind = emitter._map_kind("fwl_devmap_wan")
    assert kind is not None
    assert kind.scope is emitter.MapScope.PRIVATE
    assert kind.private_name is None

  def test_every_kind_states_why(self):
    # The rationale is the part a reader checks a new map against.
    for kind in emitter._MAP_KINDS:
      assert kind.why.strip()

  def test_single_object_emission_keeps_base_names(self):
    # `fwl compile -o` and the BPF oracle load one object and pin
    # nothing, and the runner addresses rate-limit buckets by base
    # name. Zone qualification is a bundle concern only.
    names = emitter.MapNames(None)
    assert names.counters() == "fwl_counters"
    assert names.geoip(2) == "fwl_geoip_2"
