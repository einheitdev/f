"""A port forward reached from its own segment (same-segment hairpin).

FWL_V04_SPEC.md § NAT, "A port forward from its own segment". A packet
a `dnat` and a `snat` (or `masquerade`) both translate installs two
reply mappings, the second chained (FWL_NAT_F_CHAIN), and its reply is
undone through both. What the `.pkt` loader reads of a chained mapping,
the interpreter's `NatState` on its own, and that each of corpus group
`63_nat_hairpin`'s cases goes red in the oracle a defect is planted in.
The BPF ones need CAP_BPF and skip without it: run them as root in a
network namespace of their own.
"""
from pathlib import Path

import pytest

from fwl import bpf_runner, emitter, interpreter, pkt, runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_HP = "63_nat_hairpin"

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def _oracle(name: str, case: str) -> str:
  result = runner.run_case(pkt.load(_CORPUS / case))
  return {o.name: o.status for o in result.oracles}[name]


def _ip(text: str) -> int:
  return interpreter._ipv4_to_int(text)


class TestTheLoader:
  def _mapping(self, **extra) -> dict:
    return {"proto": "tcp", "src_ip": "10.0.2.5", "dst_ip": "10.0.2.1",
            "src_port": 443, "dst_port": 40000, "new_ip": "10.0.2.6",
            "new_port": 40000, "nat_type": "dnat", **extra}

  def test_a_mapping_is_not_chained_unless_it_says_so(self):
    _, maps = pkt._parse_nat_state({"mappings": [self._mapping()]})
    assert maps[0][8] is False

  def test_chain_true_is_read(self):
    _, maps = pkt._parse_nat_state(
      {"mappings": [self._mapping(chain=True)]})
    assert maps[0][8] is True

  def test_chain_must_be_a_boolean(self):
    with pytest.raises(ValueError, match="chain must be true or false"):
      pkt._parse_nat_state({"mappings": [self._mapping(chain="yes")]})

  def test_an_ipv6_mapping_is_never_chained(self):
    m = self._mapping(src_ip="fd00::5", dst_ip="fd00::1", new_ip="fd00::6",
                      chain=True)
    with pytest.raises(ValueError, match="never chained"):
      pkt._parse_nat_state({"mappings": [m]})


class TestNatState:
  def _hairpin(self) -> interpreter.NatState:
    """The two mappings a hairpinned SYN installs, in order."""
    nat = interpreter.NatState()
    client = {"proto": "tcp", "src_ip": "10.0.2.6", "dst_ip": "203.0.113.1",
              "src_port": 40000, "dst_port": 443}
    assert nat.install_ingress_reply(client, _ip("10.0.2.5"), 443)
    forwarded = {**client, "dst_ip": "10.0.2.5"}
    assert nat.install_egress_reply(forwarded, _ip("10.0.2.1")) == 40000
    return nat

  def test_the_second_translation_of_a_packet_is_chained(self):
    view = self._hairpin().view()
    first = ("tcp", _ip("10.0.2.5"), _ip("10.0.2.6"), 443, 40000)
    second = ("tcp", _ip("10.0.2.5"), _ip("10.0.2.1"), 443, 40000)
    assert view[first] == ("snat", _ip("203.0.113.1"), 443, False)
    assert view[second] == ("dnat", _ip("10.0.2.6"), 40000, True)

  def test_a_lone_translation_is_not_chained(self):
    nat = interpreter.NatState()
    out = {"proto": "tcp", "src_ip": "10.0.0.7", "dst_ip": "8.8.8.8",
           "src_port": 40000, "dst_port": 443}
    assert nat.install_egress_reply(out, _ip("203.0.113.5")) == 40000
    assert not any(v[3] for v in nat.view().values())

  def test_a_later_packet_of_the_flow_changes_no_chain(self):
    nat = self._hairpin()
    before = nat.view()
    client = {"proto": "tcp", "src_ip": "10.0.2.6", "dst_ip": "203.0.113.1",
              "src_port": 40000, "dst_port": 443}
    assert nat.install_ingress_reply(client, _ip("10.0.2.5"), 443)
    assert nat.view() == before


def _no_chain(monkeypatch):
  """A reply is undone once, whatever its mapping says."""
  monkeypatch.setattr(interpreter.NatState, "is_chained",
                      lambda self, key: False)


def _always_chain(monkeypatch):
  """Every reply is looked up a second time."""
  monkeypatch.setattr(interpreter.NatState, "is_chained",
                      lambda self, key: True)


def _never_marked(monkeypatch):
  """The second translation of a packet installs an ordinary mapping."""
  monkeypatch.setattr(interpreter.NatState, "_mark_chain",
                      lambda self, key, came_as: None)


_UNDONE_TWICE = [
  f"{_HP}/seq_hairpin_tcp_out_and_back.pkt",
  f"{_HP}/seq_hairpin_snat_written_before_the_dnat.pkt",
  f"{_HP}/seq_hairpin_masquerade_udp.pkt",
  f"{_HP}/seq_hairpin_icmp_error_from_the_server.pkt",
  f"{_HP}/seq_hairpin_behind_two_tags_with_ip_options.pkt",
  f"{_HP}/seq_hairpin_reply_reads_established.pkt",
  f"{_HP}/seq_set_forwards_hairpin_beside_the_boxs_own_connection.pkt",
  f"{_HP}/seq_set_forwards_hairpin_udp_client_on_the_forwards_port.pkt",
]

_INTERP_DEFECTS = {
  "no chain": (_no_chain, _UNDONE_TWICE + [
    f"{_HP}/denat_a_chained_mapping_is_undone_twice.pkt"]),
  "always chain": (_always_chain, [
    f"{_HP}/denat_an_unchained_mapping_is_undone_once.pkt"]),
  "never marked": (_never_marked, _UNDONE_TWICE),
}


class TestInterpreterVacuity:
  @pytest.mark.parametrize("defect", sorted(_INTERP_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    plant, cases = _INTERP_DEFECTS[defect]
    for case in cases:
      assert _oracle("interpreter", case) == "pass", case
    plant(monkeypatch)
    for case in cases:
      assert _oracle("interpreter", case) == "fail", (defect, case)


def _patch(monkeypatch, name, old, new, count):
  text = getattr(emitter, name)
  assert text.count(old) == count, (name, old)
  monkeypatch.setattr(emitter, name, text.replace(old, new))


def _bpf_no_chain(monkeypatch):
  _patch(monkeypatch, "_NAT_HELPERS",
         "if (done == 2) fwl_nat_chain(ctx, l3, icmp);", "", 1)


def _bpf_always_chain(monkeypatch):
  _patch(monkeypatch, "_NAT_HELPERS",
         "return chained ? 2 : 1;", "return 2;", 1)


def _bpf_never_marked(monkeypatch):
  _patch(monkeypatch, "_NAT_HELPERS",
         "if (v) v->flags |= FWL_NAT_F_CHAIN;", "if (v) v->flags |= 0;", 1)


def _bpf_errors_undone_once(monkeypatch):
  """An ICMP error is undone through one mapping, a reply through two."""
  _patch(monkeypatch, "_NAT_HELPERS",
         "  if (icmp)\n    fwl_nat_step(ctx, l3, 1);\n",
         "  if (icmp)\n    return 0;\n", 1)


_BPF_DEFECTS = {
  "no chain": (_bpf_no_chain, _UNDONE_TWICE + [
    f"{_HP}/denat_a_chained_mapping_is_undone_twice.pkt"]),
  "always chain": (_bpf_always_chain, [
    f"{_HP}/denat_an_unchained_mapping_is_undone_once.pkt"]),
  "never marked": (_bpf_never_marked, _UNDONE_TWICE),
  "errors undone once": (_bpf_errors_undone_once, [
    f"{_HP}/seq_hairpin_icmp_error_from_the_server.pkt"]),
}


@_SKIP_NO_BPF
class TestBpfVacuity:
  @pytest.mark.parametrize("defect", sorted(_BPF_DEFECTS))
  def test_a_planted_defect_fails_it(self, defect, monkeypatch):
    plant, cases = _BPF_DEFECTS[defect]
    for case in cases:
      assert _oracle("bpf", case) == "pass", case
    plant(monkeypatch)
    for case in cases:
      assert _oracle("bpf", case) == "fail", (defect, case)


class TestRedirectingSequences:
  """A sequence's redirecting steps run in the BPF oracle with the
  zone's devmap given an interface, so their frames are checked."""

  _SEQ = f"{_HP}/seq_set_forwards_hairpin_udp_client_on_the_forwards_port.pkt"

  def test_every_devmap_gets_slot_zero(self):
    case = pkt.load(_CORPUS / self._SEQ)
    src = ("struct {} fwl_devmap_lan SEC(\".maps\");\n"
           "struct {}\n  fwl_devmap_wan SEC(\".maps\");\n")
    init = runner._redirect_devmap_init(src, case)
    assert init == {
      "fwl_devmap_lan": {b"\0\0\0\0": b"\1\0\0\0"},
      "fwl_devmap_wan": {b"\0\0\0\0": b"\1\0\0\0"}}

  def test_no_redirecting_step_leaves_them_empty(self):
    case = pkt.load(_CORPUS / f"{_HP}/seq_hairpin_tcp_out_and_back.pkt")
    src = "struct {} fwl_devmap_lan SEC(\".maps\");\n"
    assert runner._redirect_devmap_init(src, case) == {}

  def test_the_emitted_devmaps_are_found(self):
    case = pkt.load(_CORPUS / self._SEQ)
    program = runner._zone_program(
      runner.analyzer.analyze(runner.parser.parse(case.source_fw)),
      case.ingress_zone, case.hook)
    init = runner._redirect_devmap_init(emitter.emit(program), case)
    assert sorted(init) == ["fwl_devmap_lan", "fwl_devmap_wan"]
