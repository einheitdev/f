"""A 4-tuple that changes hands, and how long a reverse entry lives.

A pod that reached a ClusterIP from port P and then reaches the
backend's own address from P uses, as the backend sees it, the same
4-tuple twice. The Services translation recorded the first flow's reply
tuple in `fwl_svc_rev`; the second flow's replies have that tuple too.
`tests/corpus/45_tuple_reuse` runs both flows through both of a zone's
programs -- a step may name the zone's other hook, whose object shares
the bundle-wide maps -- in the spec, the interpreter and
BPF_PROG_TEST_RUN, for TCP and UDP in both families, and runs each
reverse entry through its lifetime (`fwl_svc_life`): answered or not,
closed by FINs or a RST, refreshed by its packets, and an entry from
before lifetimes.

While that Service flow holds the tuple -- it lives and has not closed
-- the newer flow leaves with another source port, in either order:
a direct flow after a Service flow (`fwl_svc_port`), a Service flow
after a direct one the node's conntrack holds, or after another Service
flow (the port in `fwl_svc_fwd`); its replies are given the client's
own port back (`fwl_svc_life.cport`). Through 0.12 the newer flow took
the tuple instead, and the open connection was lost.

A `snat_remote` zone (the uplink) moves nothing. There, a newer flow
that would share a 4-tuple at an address of the node's own -- a
LoadBalancer connection to a backend at the node's address and a
direct one to that address and port, from one client port, in either
order, or two frontends with one such backend -- has its opening
packet dropped, counted `clash`, and the older connection keeps the
tuple; a direct flow to an address that is no local endpoint's still
takes it. Before, the newer flow took the tuple there, and the older
connection was reset or stalled (kind_gateway's G11 and G12 under a
connection flood).

This file holds the lifetime model to the program's constants, the
loader to what it refuses, the multi-object sequence to sharing what it
must and nothing else, and plants defects -- in the interpreter and in
the emitted C -- each of which must turn a corpus case red in the
oracle it was planted in.
"""

import re
from pathlib import Path

import pytest

from fwl import analyzer, emitter, interpreter, parser, pkt, service_lb
from fwl import runner as fwl_runner

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "45_tuple_reuse"
_CASES = sorted(_DIR.glob("*.pkt"))
_TCP = service_lb.PROTOS["tcp"]
_UDP = service_lb.PROTOS["udp"]
_ST = service_lb.REV_STATES


def _case(stem: str) -> Path:
  return _DIR / f"{stem}.pkt"


def _cases(*parts: str) -> list[Path]:
  return [p for p in _CASES if any(s in p.stem for s in parts)]


# A ClusterIP flow, then a direct one on its tuple.
_DIRECT4 = _cases("seq_tcp_direct", "seq_udp_direct")
_DIRECT6 = _cases("seq_tcp6_direct", "seq_udp6_direct")
# A reverse entry that ends and stops translating.
_ENDS = _cases("stops_translating", "lives_", "ended_flow",
               "without_a_lifetime", "unanswered")
# A SYN on a finished flow chosen afresh.
_AFRESH = _cases("chosen_afresh")
# Both flows on one 4-tuple live: the newer leaves from another port.
_LIVE4 = _cases("seq_tcp_both_live", "seq_udp_both_live")
_LIVE6 = _cases("seq_tcp6_both_live", "seq_udp6_both_live")
_DIRECT_FIRST = _cases("clusterip_after_direct")
_SERVICE_FIRST = _cases("direct_after_clusterip")

_SOURCE = """\
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
table services6 {
  kind = service6
  max = 64
  backends = svc_backends6
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}
table svc_backends6 {
  kind = backend6
  max = 256
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}

endpoints pods { services = services services6 = services6 }

@tc_ingress(pods)
allow

@tc_egress(pods)
allow
"""


class _Undirected:
  """A Services state whose reverse entries all read as no direct
  flow's: the flow record's defect, planted in the interpreter."""

  def __init__(self, services):
    self.rev = {k: v._replace(direct=False)
                for k, v in services.rev.items()}


def _program():
  return analyzer.analyze(parser.parse(_SOURCE))


def _hook(program, hook):
  return fwl_runner._zone_program(program, None, hook)


# --- the model ------------------------------------------------------------


class TestLifetimes:
  """`service_lb`'s lifetimes: kube-proxy's conntrack timeouts."""

  @pytest.mark.parametrize("proto,state,seconds", [
    (_TCP, 0, 60),
    (_TCP, _ST["replied"], 86400),
    (_TCP, _ST["replied"] | _ST["fin_in"], 86400),
    (_TCP, _ST["replied"] | _ST["fin_out"], 86400),
    (_TCP, _ST["replied"] | _ST["fin_out"] | _ST["fin_in"], 10),
    (_TCP, _ST["rst"], 10),
    (_TCP, _ST["fin_out"] | _ST["fin_in"], 10),
    (_UDP, 0, 30),
    (_UDP, _ST["replied"], 120),
    # UDP has no FIN or RST, whatever the bits say.
    (_UDP, _ST["replied"] | _ST["rst"], 120),
  ])
  def test_the_lifetime_of_each_state(self, proto, state, seconds):
    assert service_lb.rev_lifetime(proto, state) == seconds

  def test_what_a_packet_shows(self):
    fin, syn, rst, ack = 0x01, 0x02, 0x04, 0x10
    assert service_lb.rev_shows(_TCP, syn, False) == 0
    assert service_lb.rev_shows(_TCP, syn | ack, True) == _ST["replied"]
    assert service_lb.rev_shows(_TCP, fin | ack, False) == _ST["fin_out"]
    assert service_lb.rev_shows(_TCP, fin | ack, True) == (
      _ST["replied"] | _ST["fin_in"])
    assert service_lb.rev_shows(_TCP, rst, False) == _ST["rst"]
    assert service_lb.rev_shows(_UDP, fin | rst, True) == _ST["replied"]

  def test_an_entry_without_a_lifetime_lives_and_a_packet_begins_one(self):
    old = service_lb.Rev(1, 80, False)
    assert service_lb.rev_live(_UDP, old)
    got = service_lb.rev_touch(old, _ST["replied"])
    assert (got.state, got.age) == (_ST["replied"], 0.0)

  def test_an_entry_lives_to_its_lifetime_and_no_longer(self):
    ent = service_lb.Rev(1, 80, False, _ST["replied"], 120.0)
    assert service_lb.rev_live(_UDP, ent)
    assert not service_lb.rev_live(_UDP, ent._replace(age=120.5))

  def test_the_program_has_the_models_numbers(self):
    text = emitter.emit(_hook(_program(), "tc_egress"))
    defines = dict(re.findall(r"#define (FWL_SVC_(?:ST|LIFE)_\w+)\s+(\w+)",
                              text))
    for name, bit in _ST.items():
      assert int(defines[f"FWL_SVC_ST_{name.upper()}"], 16) == bit
    for name in ("TCP_NEW", "TCP", "TCP_CLOSED", "UDP_NEW", "UDP"):
      assert int(defines[f"FWL_SVC_LIFE_{name}"].rstrip("ULL")) == getattr(
        service_lb, f"LIFE_{name}")

  def test_the_reverse_entries_keep_their_layout(self):
    # The lifetime is a map of its own so that a node's reverse entries
    # are adopted across the upgrade that brings it: their layout is
    # the one every earlier bundle pinned.
    text = emitter.emit(_hook(_program(), "tc_egress"))
    assert ("struct fwl_svc_rev_val {\n  __be32 addr;\n  __be16 port;\n"
            "  __u8 flags;\n  __u8 pad;\n};") in text
    assert ("struct fwl_svc6_rev_val {\n  __be32 addr[4];\n"
            "  __be16 port;\n  __u8 flags;\n  __u8 pad;\n};") in text
    # The client's own port went into what was pad: the 16 bytes an
    # older datapath pinned, its entries reading 0 (no port given).
    assert ("struct fwl_svc_life {\n  __u64 seen;\n  __u8 state;\n"
            "  __u8 pad;\n  __be16 cport;\n  __u8 pad2[4];\n};") in text
    assert ("struct fwl_svc_fwd_val {\n  __be32 ip;\n  __be16 port;\n"
            "  __u16 pad;\n  __u32 number;\n};") in text
    ent = service_lb.Rev(0x0A600010, 80, True, _ST["replied"], 0.0)
    assert len(service_lb.rev_value_bytes(ent)) == 8
    assert len(service_lb.life_value_bytes(ent, 10**12)) == 16
    old = (10**12).to_bytes(8, "little") + bytes([_ST["replied"]]) + bytes(7)
    got = service_lb.rev_from_bytes(service_lb.rev_value_bytes(ent), old,
                                    10**12)
    assert got.moved_from == 0 and not got.direct

  def test_a_round_trip_through_the_bytes(self):
    ent = service_lb.Rev(0x0A600010, 80, False, _ST["replied"], 5.0)
    now = 10**12
    got = service_lb.rev_from_bytes(
      service_lb.rev_value_bytes(ent),
      service_lb.life_value_bytes(ent, now), now)
    assert got == ent
    assert service_lb.rev_from_bytes(
      service_lb.rev_value_bytes(ent)) == service_lb.Rev(
        0x0A600010, 80, False)

  def test_the_flow_maps_keep_the_shapes_012_pinned(self):
    # fd adopts a pin whose type, key and value sizes, size and flags
    # match the incoming bundle's (src/bpf_loader.cc PinVerdict): what
    # 0.12.0 declared, read off its emitter.
    text = "\n".join(emitter.emit_bundle(_program()).values())
    for name, key, value in (
        ("fwl_svc_fwd", "fwl_svc_flow", "fwl_svc_fwd_val"),
        ("fwl_svc_rev", "fwl_svc_flow", "fwl_svc_rev_val"),
        ("fwl_svc_life", "fwl_svc_flow", "fwl_svc_life"),
        ("fwl_svc6_fwd", "fwl_svc6_flow", "fwl_svc6_fwd_val"),
        ("fwl_svc6_rev", "fwl_svc6_flow", "fwl_svc6_rev_val"),
        ("fwl_svc6_life", "fwl_svc6_flow", "fwl_svc_life")):
      decl = ("  __uint(type, BPF_MAP_TYPE_LRU_HASH);\n"
              f"  __type(key, struct {key});\n"
              f"  __type(value, struct {value});\n"
              "  __uint(max_entries, 65536);\n"
              "  __uint(pinning, LIBBPF_PIN_BY_NAME);\n"
              f"}} {name} SEC")
      assert decl in text, name
    for struct_, body in (
        ("fwl_svc_flow", "__be32 saddr; __be32 daddr; __be16 sport; "
         "__be16 dport; __u8 proto; __u8 pad[3];"),
        ("fwl_svc_fwd_val", "__be32 ip; __be16 port; __u16 pad; "
         "__u32 number;"),
        ("fwl_svc6_fwd_val", "__be32 ip[4]; __be16 port; __u16 pad; "
         "__u32 number;"),
        ("fwl_svc6_rev_val", "__be32 addr[4]; __be16 port; __u8 flags; "
         "__u8 pad;")):
      m = re.search(r"struct " + struct_ + r" \{\n((?:  .*\n)+?)\};", text)
      assert m and " ".join(m.group(1).split()) == body, struct_

  def test_a_moved_flow_round_trips_through_the_bytes(self):
    now = 10**12
    ent = service_lb.Rev(0x0AF40014, 8080, False, _ST["replied"], 2.0,
                         moved_from=40000, direct=True)
    got = service_lb.rev_from_bytes(
      service_lb.rev_value_bytes(ent),
      service_lb.life_value_bytes(ent, now), now)
    assert got == ent
    fwd = service_lb.Fwd(0x0AF40014, 8080, 7, 61392)
    raw = service_lb.fwd_value_bytes(fwd)
    # The port goes into the pad, network order.
    assert raw[6:8] == (61392).to_bytes(2, "big")
    assert service_lb.fwd_from_bytes(raw) == fwd
    assert service_lb.port_from_bytes(
      service_lb.port_value_bytes(61392)) == 61392

  def test_the_lifetimes_persist_beside_the_reverse(self):
    names = emitter.persistent_map_names(_program())
    for name in ("fwl_svc_rev", "fwl_svc_life", "fwl_svc6_rev",
                 "fwl_svc6_life", "fwl_svc_port", "fwl_svc6_port"):
      assert name in names


class TestThePorts:
  """The ports a flow may be given: the model's and the program's."""

  def test_the_program_has_the_models_range(self):
    text = emitter.emit(_hook(_program(), "tc_ingress"))
    defines = dict(re.findall(r"#define (FWL_SVC_PORT_\w+)\s+(\w+)", text))
    assert int(defines["FWL_SVC_PORT_MIN"]) == service_lb.PORT_MIN
    assert int(defines["FWL_SVC_PORT_SPAN"]) == service_lb.PORT_SPAN
    assert int(defines["FWL_SVC_PORT_TRIES"]) == service_lb.PORT_TRIES
    assert service_lb.PORT_MIN + service_lb.PORT_SPAN - 1 == 65535
    assert ("#define FWL_SVC_REV_DIRECT " f"{service_lb.REV_DIRECT}"
            in text)

  def test_the_candidates_are_in_range_distinct_and_from_the_hash(self):
    seen = set()
    for sport in range(30000, 30400):
      flow = (0x0AF4000A, 0x0AF40014, sport, 8080, _TCP)
      got = service_lb.move_candidates(flow)
      assert len(set(got)) == service_lb.PORT_TRIES
      assert all(service_lb.PORT_MIN <= p <= 65535 for p in got)
      # One after another, wrapping within the range.
      first = got[0] - service_lb.PORT_MIN
      assert [p - service_lb.PORT_MIN for p in got] == [
        (first + i) % service_lb.PORT_SPAN
        for i in range(service_lb.PORT_TRIES)]
      seen.add(got[0])
    # The hash spreads them: 400 flows, few collisions.
    assert len(seen) > 350

  def test_a_closed_flow_holds_nothing_and_an_old_entry_holds(self):
    assert service_lb.rev_held(_TCP, service_lb.Rev(1, 80, False))
    assert service_lb.rev_held(
      _TCP, service_lb.Rev(1, 80, False, _ST["replied"], 5.0))
    assert not service_lb.rev_held(
      _TCP, service_lb.Rev(1, 80, False, _ST["replied"] | _ST["rst"], 1.0))
    assert not service_lb.rev_held(
      _UDP, service_lb.Rev(1, 80, False, 0, 31.0))

  def test_a_snat_remote_zone_moves_nothing(self):
    source = _SOURCE.replace(
      "endpoints pods { services = services services6 = services6 }",
      "endpoints pods { services = services services6 = services6 "
      "source_check = off snat_remote = on }")
    program = analyzer.analyze(parser.parse(source))
    text = emitter.emit(_hook(program, "tc_ingress"))
    assert "fwl_svc_pick(f, &rk, now)" not in text
    assert "&fwl_svc_port, f)" not in text
    moving = emitter.emit(_hook(_program(), "tc_ingress"))
    assert "fwl_svc_pick(f, &rk, now)" in moving
    assert "fwl_svc6_pick(f, &rk, now)" in moving


# --- the loader -----------------------------------------------------------


class TestTheLoader:
  """A step's `hook`, and a reverse entry's `state` and `age`."""

  _HEAD = ('name: x\nsource_fw: |\n  endpoints pods\n'
           '  @tc_ingress(pods)\n  allow\n  @tc_egress(pods)\n  allow\n')

  def _load(self, tmp_path, text):
    path = tmp_path / "case.pkt"
    path.write_text(text)
    return pkt.load(path)

  def _seq(self, hook, step_hook):
    return (self._HEAD + f"hook: {hook}\nsequence:\n"
            f"  - builder: tcp()\n    hook: {step_hook}\n"
            "    expected: {bpf_action: allow}\n")

  def test_a_step_names_the_other_hook(self, tmp_path):
    case = self._load(tmp_path, self._seq("tc_ingress", "tc_egress"))
    assert case.sequence[0].hook == "tc_egress"

  def test_a_step_naming_its_cases_hook_names_none(self, tmp_path):
    case = self._load(tmp_path, self._seq("tc_ingress", "tc_ingress"))
    assert case.sequence[0].hook is None

  @pytest.mark.parametrize("hook,step_hook", [
    ("xdp", "tc_egress"), ("tc_ingress", "xdp"), ("tc_egress", "nope")])
  def test_a_step_hook_outside_tc_is_refused(self, tmp_path, hook,
                                             step_hook):
    with pytest.raises(ValueError, match="tc_ingress or tc_egress"):
      self._load(tmp_path, self._seq(hook, step_hook))

  def test_a_step_hook_with_endpoints_is_refused(self, tmp_path):
    text = self._seq("tc_ingress", "tc_egress").replace(
      "sequence:", "endpoints:\n  - {ifname: v, addr: \"10.0.0.1\", "
      "mac: \"02:00:00:00:00:01\", host_mac: \"02:00:00:00:00:02\", "
      "ident: 1, zone: pods}\nsequence:")
    with pytest.raises(ValueError, match="runs one hook"):
      self._load(tmp_path, text)

  def test_a_seed_with_a_state_has_a_lifetime(self, tmp_path):
    case = self._load(tmp_path, (
      self._HEAD + "hook: tc_egress\nstate:\n  services:\n    rev:\n"
      '      - {flow: "10.0.0.2:80 > 10.0.0.1:9 tcp", frontend: '
      '"10.96.0.1:80", state: [replied, fin_in], age: 3}\n'
      '      - {flow: "10.0.0.2:80 > 10.0.0.1:10 tcp", frontend: '
      '"10.96.0.1:80"}\n'
      "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: allow\n"))
    _, rev = case.service_seed
    got = {k[3]: (v.state, v.age) for k, v in rev.items()}
    assert got == {9: (_ST["replied"] | _ST["fin_in"], 3.0),
                   10: (None, None)}

  @pytest.mark.parametrize("entry,match", [
    ('state: [bogus]', "state is a list of"),
    ('state: replied', "state is a list of"),
  ])
  def test_a_bad_state_is_refused(self, tmp_path, entry, match):
    with pytest.raises(ValueError, match=match):
      self._load(tmp_path, (
        self._HEAD + "hook: tc_egress\nstate:\n  services:\n    rev:\n"
        '      - {flow: "10.0.0.2:80 > 10.0.0.1:9 tcp", frontend: '
        f'"10.96.0.1:80", {entry}}}\n'
        "test_packet:\n  builder: tcp()\nexpected:\n  bpf_action: allow\n"))

  def test_an_expectation_carries_no_age(self, tmp_path):
    with pytest.raises(ValueError,
                       match="optionally hairpin, dsr, direct, moved_from, "
                       "state\\b(?! and age)"):
      self._load(tmp_path, (
        self._HEAD + "hook: tc_egress\ntest_packet:\n  builder: tcp()\n"
        "expected:\n  bpf_action: allow\n  service_flows:\n    rev:\n"
        '      - {flow: "10.0.0.2:80 > 10.0.0.1:9 tcp", frontend: '
        '"10.96.0.1:80", age: 3}\n'))


class TestTheSharedMaps:
  """A sequence's objects share the bundle-wide maps, and only those."""

  def test_the_flow_maps_are_shared_and_the_counters_are_not(self):
    program = _program()
    ingress = emitter.emit(_hook(program, "tc_ingress"))
    egress = emitter.emit(_hook(program, "tc_egress"))
    shared = fwl_runner._shared_maps(ingress, [egress])
    for name in ("fwl_svc_fwd", "fwl_svc_rev", "fwl_svc_life",
                 "fwl_svc6_rev", "fwl_svc6_life", "fwl_svc_stats"):
      assert name in shared, name
    # Declared by one object only: not shared.
    assert "fwl_ep_addr4" in ingress and "fwl_ep_addr4" not in shared

  def test_a_private_map_both_declare_is_not_shared(self):
    both = ('} fwl_counters SEC(".maps");\n'
            '} fwl_svc_rev SEC(".maps");\n')
    assert fwl_runner._shared_maps(both, [both]) == {"fwl_svc_rev"}

  def test_one_object_shares_nothing(self):
    assert fwl_runner._shared_maps("} fwl_svc_rev SEC(\".maps\");",
                                   []) == frozenset()


# --- vacuity -----------------------------------------------------------------


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 22
    assert len(_DIRECT4) >= 3 and len(_DIRECT6) >= 2
    assert len(_ENDS) >= 8 and len(_AFRESH) >= 2

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _DIRECT4 + _DIRECT6,
                           ids=lambda p: p.stem)
  def test_an_interpreter_where_a_direct_flow_takes_nothing_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_direct",
                        lambda *a, **k: (None, {}))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _ENDS, ids=lambda p: p.stem)
  def test_an_interpreter_where_nothing_ends_goes_red(self, monkeypatch,
                                                      path):
    monkeypatch.setattr(service_lb, "rev_live", lambda proto, ent: True)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_that_sees_no_fin_or_rst_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(
      service_lb, "rev_shows",
      lambda proto, flags, reply: _ST["replied"] if reply else 0)
    for stem in ("seq_a_closed_flow_stops_translating_after_ten_seconds",
                 "seq_a_reset_flow_stops_translating_after_ten_seconds",
                 "seq_tcp6_a_closed_flow_stops_translating_after_ten_"
                 "seconds"):
      statuses = _statuses(fwl_runner.run_case(pkt.load(_case(stem))))
      assert statuses["interpreter"] == "fail", (stem, statuses)

  def test_an_interpreter_that_never_refreshes_goes_red(self, monkeypatch):
    monkeypatch.setattr(
      service_lb, "rev_touch",
      lambda ent, shows: ent._replace(state=(ent.state or 0) | shows,
                                      age=ent.age or 0.0))
    path = _case("seq_udp_lives_two_minutes_answered_half_a_minute_not")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _AFRESH, ids=lambda p: p.stem)
  def test_an_interpreter_keeping_a_finished_flows_backend_goes_red(
      self, monkeypatch, path):
    # A backend still in the table kept, whatever the SYN finds.
    monkeypatch.setattr(
      interpreter, "_svc_keeps",
      lambda state, flow, ip, port, alive, flags, moved=0: alive)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  # The emitted programs.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DIRECT4 + _DIRECT6,
                           ids=lambda p: p.stem)
  def test_objects_that_do_not_share_their_maps_go_red(self, monkeypatch,
                                                       path):
    # The runner's half: a reply's program that cannot see what the
    # client's wrote would pass nothing here.
    monkeypatch.setattr(fwl_runner, "_shared_maps",
                        lambda c_source, others: frozenset())
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DIRECT4, ids=lambda p: p.stem)
  def test_an_object_where_a_direct_flow_takes_nothing_goes_red(
      self, monkeypatch, path):
    self._plant(monkeypatch, "_SVC_XLATE_TEMPLATE",
                "  if (!sv) return fwl_svc_direct(ctx, &f, l4, tcp, now);\n",
                "  if (!sv) return FWL_CONTINUE;\n")
    self._red_on_bpf(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DIRECT6, ids=lambda p: p.stem)
  def test_an_object_where_a_direct_flow6_takes_nothing_goes_red(
      self, monkeypatch, path):
    self._plant(monkeypatch, "_SVC6_XLATE_TEMPLATE",
                "  if (!sv) return fwl_svc6_direct(ctx, f, l4, tcp, now);\n",
                "  if (!sv) return FWL_CONTINUE;\n")
    self._red_on_bpf(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # A reply on an ended flow translated anyway, either family.
    ("seq_a_closed_flow_stops_translating_after_ten_seconds",
     "_SVC_OUT_TEMPLATE", "  if (!fwl_svc_lives(proto, l, now)) {{\n",
     "  if (0) {{\n"),
    ("seq_udp6_unanswered_lives_half_a_minute",
     "_SVC6_OUT_TEMPLATE", "  if (!fwl_svc_lives(proto, l, now)) {{\n",
     "  if (0) {{\n"),
    # An ICMP error about an ended flow given the frontend.
    ("pass_an_error_about_an_ended_flow_is_left_alone",
     "_SVC_OUT_TEMPLATE",
     "  if (!fwl_svc_lives(proto, el, bpf_ktime_get_ns())) return XDP_PASS;\n",
     ""),
    # No FIN seen, and no RST.
    ("seq_a_closed_flow_stops_translating_after_ten_seconds",
     "_SVC_HELPERS_TEMPLATE", "    if (tcp & FWL_SVC_TCP_FIN)\n",
     "    if (0)\n"),
    ("seq_a_reset_flow_stops_translating_after_ten_seconds",
     "_SVC_HELPERS_TEMPLATE",
     "    if (tcp & FWL_SVC_TCP_RST) st |= FWL_SVC_ST_RST;\n", ""),
    # An answer never noted: the unanswered lifetime throughout.
    ("seq_udp_lives_two_minutes_answered_half_a_minute_not",
     "_SVC_HELPERS_TEMPLATE",
     "  __u8 st = reply ? FWL_SVC_ST_REPLIED : 0;\n",
     "  __u8 st = 0;\n"),
    # A packet that never refreshes its flow's lifetime.
    ("seq_udp_lives_two_minutes_answered_half_a_minute_not",
     "_SVC_HELPERS_TEMPLATE", "    l->seen = now;\n", ""),
    # The lifetime in milliseconds.
    ("seq_an_open_flow_lives_a_day", "_SVC_HELPERS_TEMPLATE",
     "life * 1000000000ULL", "life * 1000000ULL"),
    # An entry with no lifetime read as ended.
    ("seq_an_entry_without_a_lifetime_lives_until_its_next_packet",
     "_SVC_HELPERS_TEMPLATE", "  return !l || fwl_svc_live(",
     "  return l && fwl_svc_live("),
    # A SYN on a finished flow keeping the old backend.
    ("pass_a_syn_on_a_closed_flow_is_chosen_afresh",
     "_SVC_XLATE_TEMPLATE",
     "  if (alive)\n    return !l || (!fwl_svc_closed(f->proto, l->state) &&\n",
     "  if (alive)\n    return 1 || (!fwl_svc_closed(f->proto, l->state) &&\n"),
    # A new connection on a closed tuple keeping the closed state.
    ("seq_a_new_connection_on_a_closed_tuple_starts_afresh",
     "_SVC_XLATE_TEMPLATE",
     "  if (ours && !fwl_svc_syn(tcp) && fwl_svc_lives(proto, hl, now)) {{\n",
     "  if (ours && fwl_svc_lives(proto, hl, now)) {{\n"),
  ])
  def test_a_broken_lifetime_fails_on_bpf(self, monkeypatch, stem, which,
                                          cut, paste):
    self._plant(monkeypatch, which, cut, paste)
    self._red_on_bpf(_case(stem))

  # A 4-tuple two flows would share: the interpreter.
  @pytest.mark.parametrize("path", _LIVE4 + _LIVE6, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_finds_a_port_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_pick", lambda *a: None)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _DIRECT_FIRST, ids=lambda p: p.stem)
  def test_an_interpreter_that_reads_no_conntrack_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_ct_held", lambda ct, flow: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_where_a_closed_direct_flow_holds_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(
      interpreter, "_svc_ct_held",
      lambda ct, flow: ct is not None and (
        service_lb.PROTO_NAMES[flow[4]], *flow[:4]) in ct.entries())
    path = _case("seq_a_closed_direct_flow_moves_nothing")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _LIVE4 + _LIVE6, ids=lambda p: p.stem)
  def test_an_interpreter_that_gives_no_port_back_goes_red(
      self, monkeypatch, path):
    real = interpreter.reverse_service

    def without_port(packet, state):
      back = real(packet, state)
      if back:
        back.pop("dst_port", None)
      return back
    monkeypatch.setattr(interpreter, "reverse_service", without_port)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_where_a_closed_flow_holds_its_port_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(service_lb, "rev_held",
                        lambda proto, ent: service_lb.rev_live(proto, ent))
    path = _case("pass_a_closed_flows_port_is_free")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_where_a_moved_flow_forgets_its_port_goes_red(
      self, monkeypatch):
    real = interpreter._svc_direct

    def forgetting(state, flow, *a, **k):
      state.ports.pop(flow, None)
      return real(state, flow, *a, **k)
    monkeypatch.setattr(interpreter, "_svc_direct", forgetting)
    path = _case("seq_tcp_both_live_direct_after_clusterip")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_recording_a_direct_flows_service_goes_red(
      self, monkeypatch):
    real = interpreter._flow_service if hasattr(
      interpreter, "_flow_service") else None
    assert real is not None
    monkeypatch.setattr(
      interpreter, "_flow_service",
      lambda program, record, services: real(program, record, _Undirected(
        services)))
    path = _case("seq_a_moved_flow_is_recorded_as_it_leaves")
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  # A 4-tuple two flows would share: the programs.
  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # A moved direct flow that forgets its port: its ACK leaves from the
    # client's own.
    ("seq_tcp_both_live_direct_after_clusterip", "_SVC_MOVE_KEPT",
     "  if (pv) {{\n", "  if (0) {{\n"),
    ("seq_tcp6_both_live_direct_after_clusterip", "_SVC6_MOVE_KEPT",
     "  if (pv) {{\n", "  if (0) {{\n"),
    # A direct flow never given a port: the tuple taken as through 0.12.
    ("seq_udp_both_live_direct_after_clusterip", "_SVC_MOVE_NEW",
     "    if (fwl_svc_pick(f, &rk, now)) {{\n", "    if (0) {{\n"),
    ("seq_udp6_both_live_direct_after_clusterip", "_SVC6_MOVE_NEW",
     "    if (fwl_svc6_pick(f, &rk, now)) {{\n", "    if (0) {{\n"),
    # A Service flow that reads no direct flow in conntrack.
    ("seq_tcp_both_live_clusterip_after_direct", "_SVC_MOVE_SERVICE",
     "               : fresh && fwl_svc_ct_held(&t)) {{\n",
     "               : 0) {{\n"),
    ("seq_udp6_both_live_clusterip_after_direct", "_SVC6_MOVE_SERVICE",
     "               : fresh && fwl_svc6_ct_held(f->saddr, be.ip, out, "
     "be.port,\n", "               : 0 && fwl_svc6_ct_held(f->saddr, "
     "be.ip, out, be.port,\n"),
    # Another Service flow on the tuple not read as holding it.
    ("seq_two_clusterips_one_backend_one_port", "_SVC_MOVE_SERVICE",
     "      if (have ? !ours && fwl_svc_held(proto, hl, now)\n",
     "      if (have ? 0\n"),
    # A direct flow conntrack has closed read as holding the tuple.
    ("seq_a_closed_direct_flow_moves_nothing", "_SVC_CT_HELD",
     "  return t->proto != IPPROTO_TCP ||\n", "  return 1 ||\n"),
    # A closed flow's port held.
    ("pass_a_closed_flows_port_is_free", "_SVC_HELPERS_TEMPLATE",
     "  return !l || (fwl_svc_live(proto, l->seen, l->state, now) &&\n"
     "                !fwl_svc_closed(proto, l->state));\n",
     "  return !l || fwl_svc_live(proto, l->seen, l->state, now);\n"),
    # The ports tried from another hash.
    ("pass_a_held_port_is_passed_over", "_SVC_XLATE_TEMPLATE",
     "  __u32 h = fwl_svc_flow_hash(f, 0);\n",
     "  __u32 h = fwl_svc_flow_hash(f, 1);\n"),
    # No port free not counted, the tuple not taken.
    ("pass_with_no_port_free_the_tuple_is_taken", "_SVC_MOVE_NEW",
     "    fwl_svc_stat(FWL_SVC_STAT_CLASH);\n", ""),
    # A reply not given the client's port back, either family.
    ("seq_tcp_both_live_direct_after_clusterip", "_SVC_OUT_TEMPLATE",
     "  __be16 cport = l ? l->cport : 0;\n", "  __be16 cport = 0;\n"),
    ("seq_udp6_both_live_clusterip_after_direct", "_SVC6_OUT_TEMPLATE",
     "  __be16 cport = l ? l->cport : 0;\n", "  __be16 cport = 0;\n"),
    # An ICMP error's datagram not given the client's port back.
    ("seq_an_error_about_a_moved_direct_flow", "_SVC_OUT_TEMPLATE",
     "  __be16 cport = el ? el->cport : 0;\n", "  __be16 cport = 0;\n"),
    ("seq_an_error_about_a_moved_clusterip_flow", "_SVC_OUT_TEMPLATE",
     "  __be16 cport = el ? el->cport : 0;\n", "  __be16 cport = 0;\n"),
    # A direct flow's error given the backend as a frontend.
    ("seq_an_error_about_a_moved_direct_flow", "_SVC_OUT_TEMPLATE",
     "  if ((!(rv->flags & FWL_SVC_REV_DIRECT) &&\n",
     "  if ((1 &&\n"),
    # A Service flow's port left in the translation, not given out.
    ("seq_tcp_both_live_clusterip_after_direct", "_SVC_XLATE_TEMPLATE",
     "      (out != f.sport &&\n", "      (0 &&\n"),
  ])
  def test_a_broken_move_fails_on_bpf(self, monkeypatch, stem, which, cut,
                                      paste):
    self._plant(monkeypatch, which, cut, paste)
    self._red_on_bpf(_case(stem))

  @_SKIP_NO_BPF
  def test_a_record_naming_a_direct_flows_service_fails_on_bpf(
      self, monkeypatch):
    from fwl import flow_abi
    text = flow_abi.SVC4_TEMPLATE
    cut = ("      if (rv && !(rv->flags & (FWL_SVC_REV_HAIRPIN |\n"
           "                               FWL_SVC_REV_DIRECT))) {{\n")
    assert text.count(cut) == 1
    monkeypatch.setattr(flow_abi, "SVC4_TEMPLATE", text.replace(
      cut, "      if (rv && !(rv->flags & FWL_SVC_REV_HAIRPIN)) {{\n"))
    self._red_on_bpf(_case("seq_a_moved_flow_is_recorded_as_it_leaves"))

  @staticmethod
  def _red_on_bpf(path):
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @staticmethod
  def _plant(monkeypatch, which, cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))


# The uplink's cases: a 4-tuple held at the node's own address.
_UPLINK_DIRECT = _cases("seq_uplink_a_direct", "seq_uplink6_a_direct")
_UPLINK_SERVICE = _cases("seq_uplink_an_lb", "seq_uplink6_an_lb",
                         "pass_uplink_a_second_frontends")
_UPLINK_KEPT = _cases("seq_uplink_an_lb_connection_with_a_kept_backend")
_UPLINK_PASSING = _cases("pass_uplink_a_direct_syn_passing_through")


class TestTheUplinkKeepsATupleHeldHere:
  """A `snat_remote` zone drops the newer flow's opening packet where a
  4-tuple would be shared at an address of the node's, and lets a flow
  passing through take it."""

  def test_the_cases_are_there(self):
    assert len(_UPLINK_DIRECT) == 2
    assert len(_UPLINK_SERVICE) == 4
    assert len(_UPLINK_KEPT) == 1
    assert len(_UPLINK_PASSING) == 1

  def test_a_snat_remote_zone_drops_and_a_pod_zone_moves(self):
    source = _SOURCE.replace(
      "endpoints pods { services = services services6 = services6 }",
      "endpoints pods { services = services services6 = services6 "
      "source_check = off snat_remote = on }")
    text = emitter.emit(_hook(analyzer.analyze(parser.parse(source)),
                              "tc_ingress"))
    assert "bpf_map_lookup_elem(&fwl_ep_addr4, &f->daddr) &&" in text
    assert "hep = bpf_map_lookup_elem(&fwl_ep_addr4, &be.ip);" in text
    assert text.count("struct fwl_ep_key6 hk6") == 2
    moving = emitter.emit(_hook(_program(), "tc_ingress"))
    assert "hk6" not in moving
    assert "&fwl_ep_addr4, &f->daddr) &&" not in moving

  # The interpreter.

  @pytest.mark.parametrize("path", _UPLINK_DIRECT, ids=lambda p: p.stem)
  def test_an_interpreter_where_a_direct_flow_takes_a_held_tuple_goes_red(
      self, monkeypatch, path):
    real = interpreter._svc_direct
    monkeypatch.setattr(interpreter, "_svc_direct",
                        lambda *a, **k: real(*a, **{**k, "hold": False}))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _UPLINK_SERVICE, ids=lambda p: p.stem)
  def test_an_interpreter_where_a_service_flow_takes_a_held_tuple_goes_red(
      self, monkeypatch, path):
    real = interpreter._svc_record
    monkeypatch.setattr(interpreter, "_svc_record",
                        lambda *a, **k: real(*a, **{**k, "hold": False}))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _UPLINK_PASSING, ids=lambda p: p.stem)
  def test_an_interpreter_holding_every_address_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_local", lambda *a, **k: True)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  # The emitted program, under BPF_PROG_TEST_RUN.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("which,paths", [
    ("_SVC_HOLD_NEW", [_case(
      "seq_uplink_a_direct_connection_on_a_live_lb_flows_tuple_is_dropped")]),
    ("_SVC6_HOLD_NEW", [_case(
      "seq_uplink6_a_direct_connection_on_a_live_lb_flows_tuple_is_dropped")]),
    ("_SVC_HOLD_SERVICE", [
      _case("seq_uplink_an_lb_connection_on_a_live_direct_flows_tuple_is_"
            "dropped"),
      _case("pass_uplink_a_second_frontends_syn_on_a_live_tuple_is_dropped")]),
    ("_SVC6_HOLD_SERVICE", [_case(
      "seq_uplink6_an_lb_connection_on_a_live_direct_flows_tuple_is_"
      "dropped")]),
  ])
  def test_a_program_that_takes_a_held_tuple_fails_on_bpf(
      self, monkeypatch, which, paths):
    monkeypatch.setattr(emitter, which, "")
    for path in paths:
      TestTheCorpusIsNotVacuous._red_on_bpf(path)

  @_SKIP_NO_BPF
  def test_a_program_holding_every_address_fails_on_bpf(self, monkeypatch):
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, "_SVC_HOLD_NEW",
      "  if (bpf_map_lookup_elem(&fwl_ep_addr4, &f->daddr) &&\n"
      "      fwl_svc_held(",
      "  if (fwl_svc_held(")
    TestTheCorpusIsNotVacuous._red_on_bpf(_UPLINK_PASSING[0])

  @pytest.mark.parametrize("path", _UPLINK_KEPT, ids=lambda p: p.stem)
  def test_an_interpreter_reading_no_established_direct_flow_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_ct_opened", lambda *a: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_program_reading_conntrack_only_for_a_fresh_backend_fails(
      self, monkeypatch):
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, "_SVC_HOLD_SERVICE",
      "               : (fwl_svc_ct_held(&t) &&\n"
      "                  (fresh || fwl_svc_ct_opened(&t))){sk_held}",
      "               : (fresh && fwl_svc_ct_held(&t)){sk_held}")
    TestTheCorpusIsNotVacuous._red_on_bpf(_UPLINK_KEPT[0])


# The uplink asks the node's own sockets (`node_sockets:`), with no
# conntrack: the Service flow's cases here, direct server return's in
# 50_dsr.
_SK_DROPPED = _cases("seq_uplink_sk_an_lb", "seq_uplink6_sk_an_lb")
_SK_KEPT = _cases("seq_uplink_sk_a_kept", "seq_uplink6_sk_a_kept")
_SK_LISTENER = _cases("pass_uplink_sk_a_listener", "pass_uplink6_sk_a_listener")
_SK_UDP = _cases("pass_uplink_sk_a_tcp_socket", "pass_uplink6_sk_a_tcp_socket")
_SK_POD = _cases("pass_uplink_sk_a_socket_at_a_pods_address")
_DSR_DIR = _DIR.parent / "50_dsr"
_DSR_SOCKET = _DSR_DIR / ("seq_a_dsr_syn_on_a_direct_connections_socket_is_"
                          "dropped.pkt")
_DSR_OTHER = _DSR_DIR / ("pass_a_dsr_syn_on_another_frontends_live_entry_is_"
                         "dropped.pkt")
_DSR_CT = _DSR_DIR / ("seq_a_dsr_syn_on_a_direct_connection_conntrack_holds_"
                      "is_dropped.pkt")


class TestTheUplinkAsksTheNodesSockets:
  """A `snat_remote` zone that reads no conntrack drops a Service flow's
  or a direct server return flow's SYN whose 4-tuple at the node's own
  address a TCP socket of the node's owns (`bpf_skc_lookup_tcp`), and
  only there: not for a listener, a UDP flow, or a pod's address."""

  def test_the_cases_are_there(self):
    assert len(_SK_DROPPED) == 2
    assert len(_SK_KEPT) == 2
    assert len(_SK_LISTENER) == 2
    assert len(_SK_UDP) == 2
    assert len(_SK_POD) == 1
    for path in _SK_DROPPED + _SK_KEPT + [_DSR_SOCKET]:
      case = pkt.load(path)
      assert case.node_sockets and "conntrack" not in case.source_fw
    for path in (_DSR_SOCKET, _DSR_OTHER, _DSR_CT):
      assert path.exists(), path

  def test_only_a_snat_remote_zone_looks_a_socket_up(self):
    source = _SOURCE.replace(
      "endpoints pods { services = services services6 = services6 }",
      "endpoints pods { services = services services6 = services6 "
      "source_check = off snat_remote = on }")
    text = emitter.emit(_hook(analyzer.analyze(parser.parse(source)),
                              "tc_ingress"))
    assert text.count("bpf_skc_lookup_tcp(") == 2
    assert "fwl_svc_sk_held(ctx, &t, fresh)" in text
    assert "fwl_svc6_sk_held(ctx, f->saddr, be.ip, out, be.port," in text
    assert text.count("#ifndef FWL_SVC_SK_HELD") == 2
    moving = emitter.emit(_hook(_program(), "tc_ingress"))
    assert "bpf_skc_lookup_tcp" not in moving

  # The interpreter.

  @pytest.mark.parametrize("path", _SK_DROPPED + _SK_KEPT + [_DSR_SOCKET],
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_asks_no_socket_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_sk_held", lambda *a: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _SK_POD, ids=lambda p: p.stem)
  def test_an_interpreter_asking_for_every_address_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_node", lambda *a, **k: True)
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _SK_LISTENER, ids=lambda p: p.stem)
  def test_an_interpreter_holding_a_listener_goes_red(
      self, monkeypatch, path):
    from fwl import node_sockets
    monkeypatch.setattr(
      node_sockets, "held",
      lambda socks, c, cp, a, p: any(
        s.local == node_sockets.ipaddress.ip_address(a)
        and s.local_port == p for s in socks))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  @pytest.mark.parametrize("path", _SK_UDP, ids=lambda p: p.stem)
  def test_an_interpreter_asking_for_a_udp_flow_goes_red(
      self, monkeypatch, path):
    from fwl import node_sockets
    monkeypatch.setattr(
      interpreter, "_svc_sk_held",
      lambda state, t: node_sockets.held(state.sockets, t[0], t[2], t[1],
                                         t[3]))
    statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
    assert statuses["interpreter"] == "fail", statuses

  def test_an_interpreter_where_dsr_takes_another_frontends_tuple_goes_red(
      self, monkeypatch):
    real = interpreter.service_lb.rev_held
    calls = []
    # Held nowhere in `dsr_in` (which names the entry's frontend), as
    # the old program overwrote it.

    def rev_held(proto, ent):
      calls.append(ent)
      return False if ent.dsr else real(proto, ent)
    monkeypatch.setattr(interpreter.service_lb, "rev_held", rev_held)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DSR_OTHER)))
    assert statuses["interpreter"] == "fail", statuses
    assert calls

  def test_an_interpreter_where_dsr_reads_no_conntrack_goes_red(
      self, monkeypatch):
    monkeypatch.setattr(interpreter, "_svc_ct_held", lambda *a: False)
    statuses = _statuses(fwl_runner.run_case(pkt.load(_DSR_CT)))
    assert statuses["interpreter"] == "fail", statuses

  # The emitted program, under BPF_PROG_TEST_RUN.

  @_SKIP_NO_BPF
  # The lookups' clauses are the tc objects' alone (`_SVC_SK_CLAUSE`,
  # beside the templates they are put in).
  @pytest.mark.parametrize("which,cut,paths", [
    ("_SVC_SK_CLAUSE", "fwl_svc_sk_held(ctx, &t, fresh)",
     [p for p in _SK_DROPPED + _SK_KEPT if "uplink6" not in p.stem]),
    ("_SVC6_SK_CLAUSE",
     "fwl_svc6_sk_held(ctx, f->saddr, be.ip, out, be.port,\n"
     "                                    fresh)",
     [p for p in _SK_DROPPED + _SK_KEPT if "uplink6" in p.stem]),
    ("_DSR_SK_CLAUSE", "fwl_svc_sk_held(ctx, &t, 1)", [_DSR_SOCKET]),
  ])
  def test_a_program_that_asks_no_socket_fails_on_bpf(
      self, monkeypatch, which, cut, paths):
    TestTheCorpusIsNotVacuous._plant(monkeypatch, which, cut, "0")
    for path in paths:
      TestTheCorpusIsNotVacuous._red_on_bpf(path)

  @_SKIP_NO_BPF
  def test_a_program_asking_for_every_local_address_fails_on_bpf(
      self, monkeypatch):
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, "_SVC_SK_CLAUSE",
      "hep->zone == 0x{zone_id:08X}u &&", "")
    TestTheCorpusIsNotVacuous._red_on_bpf(_SK_POD[0])

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("which", ["_SVC_SK_HELD", "_SVC6_SK_HELD"])
  def test_a_program_holding_a_listener_fails_on_bpf(
      self, monkeypatch, which):
    # The states' macros are defined once, by the first family's helper:
    # each helper's own answer is planted.
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, which, "return fwl_svc_sk_state(state, fresh);",
      "return fwl_svc_sk_state(state, fresh) || state == BPF_TCP_LISTEN;")
    six = which == "_SVC6_SK_HELD"
    path = next(p for p in _SK_LISTENER if ("uplink6" in p.stem) == six)
    TestTheCorpusIsNotVacuous._red_on_bpf(path)

  @_SKIP_NO_BPF
  def test_a_program_asking_for_a_udp_flow_fails_on_bpf(self, monkeypatch):
    # A TCP lookup made for a UDP flow finds the TCP socket on its
    # addresses and ports.
    TestTheCorpusIsNotVacuous._plant(
      monkeypatch, "_SVC_SK_CLAUSE",
      "(proto == IPPROTO_TCP && hep->zone", "(hep->zone")
    TestTheCorpusIsNotVacuous._red_on_bpf(
      next(p for p in _SK_UDP if "uplink6" not in p.stem))

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("cut,paste,path", [
    ("    if (have ? !ours && fwl_svc_held(proto, hl, now)\n"
     "             : fwl_svc_ct_held(&t){dsr_sk_held}",
     "    if (have ? 0\n             : fwl_svc_ct_held(&t){dsr_sk_held}",
     _DSR_OTHER),
    ("             : fwl_svc_ct_held(&t){dsr_sk_held}",
     "             : 0{dsr_sk_held}", _DSR_CT),
  ], ids=["another_frontend", "conntrack"])
  def test_a_dsr_program_that_takes_a_held_tuple_fails_on_bpf(
      self, monkeypatch, cut, paste, path):
    TestTheCorpusIsNotVacuous._plant(monkeypatch, "_DSR_IN_TEMPLATE", cut,
                                     paste)
    TestTheCorpusIsNotVacuous._red_on_bpf(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _SK_DROPPED + [_DSR_SOCKET],
                           ids=lambda p: p.stem)
  def test_an_oracle_that_makes_no_socket_goes_red(self, monkeypatch,
                                                   path):
    # The seeding itself: without the sockets in the run's namespace the
    # program finds none, and the BPF oracle disagrees.
    from fwl import node_sockets
    monkeypatch.setattr(node_sockets, "seed", lambda socks, run=None: [])
    TestTheCorpusIsNotVacuous._red_on_bpf(path)
