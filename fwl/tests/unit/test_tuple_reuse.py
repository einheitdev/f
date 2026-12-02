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
    assert ("struct fwl_svc_life {\n  __u64 seen;\n  __u8 state;\n"
            "  __u8 pad[7];\n};") in text
    ent = service_lb.Rev(0x0A600010, 80, True, _ST["replied"], 0.0)
    assert len(service_lb.rev_value_bytes(ent)) == 8
    assert len(service_lb.life_value_bytes(ent, 10**12)) == 16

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

  def test_the_lifetimes_persist_beside_the_reverse(self):
    names = emitter.persistent_map_names(_program())
    for name in ("fwl_svc_rev", "fwl_svc_life", "fwl_svc6_rev",
                 "fwl_svc6_life"):
      assert name in names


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
    with pytest.raises(ValueError, match="optionally hairpin, state"):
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
    monkeypatch.setattr(interpreter, "_svc_direct", lambda *a: None)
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
    monkeypatch.setattr(interpreter, "_svc_over", lambda *a: False)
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
                "    fwl_svc_direct(&f, tcp);\n", "")
    self._red_on_bpf(path)

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DIRECT6, ids=lambda p: p.stem)
  def test_an_object_where_a_direct_flow6_takes_nothing_goes_red(
      self, monkeypatch, path):
    self._plant(monkeypatch, "_SVC6_XLATE_TEMPLATE",
                "    fwl_svc6_direct(&f, tcp);\n", "")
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
     "  if (!fwl_svc_lives(proto, bpf_map_lookup_elem(&{life_map}, &rk),\n",
     "  if (0 && !fwl_svc_lives(proto, bpf_map_lookup_elem(&{life_map}, "
     "&rk),\n"),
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
     "  if (f->proto != IPPROTO_TCP || !fwl_svc_syn(tcp)) return 0;\n",
     "  return 0;\n"),
    # A new connection on a closed tuple keeping the closed state.
    ("seq_a_new_connection_on_a_closed_tuple_starts_afresh",
     "_SVC_XLATE_TEMPLATE",
     "      have->flags == want.flags && !fwl_svc_syn(tcp) &&\n",
     "      have->flags == want.flags &&\n"),
  ])
  def test_a_broken_lifetime_fails_on_bpf(self, monkeypatch, stem, which,
                                          cut, paste):
    self._plant(monkeypatch, which, cut, paste)
    self._red_on_bpf(_case(stem))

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
