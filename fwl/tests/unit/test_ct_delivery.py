"""Conntrack and delivery: a flow is new where it is delivered.

Conntrack is one table per node, so a flow a pod's `@tc_ingress` opened
already has an entry when its first packet reaches the `@tc_egress` of
the pod on the same node it is delivered to. Such an entry is
undelivered until a `@tc_egress` block admits a packet of it, and a
`@tc_egress` block reads its forward key as absent: the destination
judges the first packet of a flow from a pod on its own node as it
judges one from another node (FWL_V04_SPEC.md § Connection tracking,
"Delivery"). These tests hold the emitter to keeping XDP as it was and
plant the defects the `51_ct_delivery` corpus exists to catch, in each
oracle separately, and require it to go red.
"""
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "51_ct_delivery"
_CASES = sorted(_DIR.glob("*.pkt"))

# The cases whose verdicts depend on the delivered state being cleared:
# a segment after the first one admitted where it was delivered.
_DELIVERED_CASES = [_DIR / f"{n}.pkt" for n in (
  "seq_a_flow_is_new_where_it_is_delivered",
  "seq_v6_a_flow_is_new_where_it_is_delivered",
  "seq_split_egress_delivers_in_a_later_stage",
  "seq_tier2_egress_delivers",
)]

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_UNIT = (
  "zone up = [up0]\n"
  "endpoints pods\n"
  "@xdp(up)\n"
  "allow if conntrack(pkt).state == established\n"
  "allow\n"
  "@tc_ingress(pods)\n"
  "allow if conntrack(pkt).state == established\n"
  "allow\n"
  "@tc_egress(pods)\n"
  "allow if conntrack(pkt).state == established\n"
  "allow\n"
)

def _statuses(result) -> dict[str, str]:
  return {o.name: o.status for o in result.oracles}

def _run(path) -> dict[str, str]:
  return _statuses(fwl_runner.run_case(pkt.load(path)))

def _object(hook: str) -> str:
  program = analyzer.analyze(parser.parse(_UNIT))
  zp = next(z for z in program.programs if z.hook.kind == hook)
  return emitter.emit(fwl_runner._zone_program(
    program, zp.zone_name, hook))

class TestTheObjects:
  """What each hook's object says, and that XDP says what it said."""

  def test_xdp_is_as_it_was(self):
    c = _object("xdp")
    assert "ct_pend" not in c
    assert "0x08" not in c
    # `tracked`, and what the GC chooses the idle timeout by.
    assert (".packets = 1, .state = 1 | (ct_k_proto == IPPROTO_TCP ? 0x80 "
            ": ct_k_proto == IPPROTO_UDP ? 0x40 : 0),\n") in c

  def test_a_tc_ingress_entry_is_undelivered(self):
    c = _object("tc_ingress")
    assert ".state = 1 | 0x08 | (ct_k_proto == IPPROTO_TCP ? 0x80 " in c
    assert "ct_pend" not in c

  def test_a_tc_egress_block_delivers(self):
    c = _object("tc_egress")
    assert "__u8 ct_pend = 0;" in c
    assert "_ct_v->state & 0x08" in c
    assert "fwl_ct_unmark(_ct_pv, 0x08);" in c
    assert "0x08," not in c

class TestTheCorpus:
  """Every case, on every oracle; and red when either half is planted
  with a defect."""

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_the_case_passes(self, path):
    statuses = _run(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] in ("pass", "skip"), statuses

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_an_interpreter_blind_to_delivery_goes_red(self, monkeypatch,
                                                     path):
    # One table, read the same from every hook: the bug as found.
    real = interpreter.ConntrackTable.state_for
    monkeypatch.setattr(
      interpreter.ConntrackTable, "state_for",
      lambda self, packet, v6=False, hook=None, mark=False:
        real(self, packet, v6, mark=mark))
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_opens_delivered_entries_goes_red(
      self, monkeypatch, path):
    # The sender's hook makes an entry like any other.
    real = interpreter.ConntrackTable.create
    monkeypatch.setattr(
      interpreter.ConntrackTable, "create",
      lambda self, packet, v6=False, hook=None: real(self, packet, v6))
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _DELIVERED_CASES, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_delivers_goes_red(self, monkeypatch,
                                                       path):
    # The destination's admission leaves the flow undelivered: every
    # later packet there reads as the first.
    real = interpreter.ConntrackTable.create

    def create(self, packet, v6=False, hook=None):
      if hook == "tc_egress":
        hook = None
      return real(self, packet, v6, hook)
    monkeypatch.setattr(interpreter.ConntrackTable, "create", create)
    assert _run(path)["interpreter"] == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_an_egress_probe_blind_to_delivery_goes_red(self, monkeypatch,
                                                      path):
    monkeypatch.setattr(emitter, "_CT_UNDELIVERED_PROBE", "")
    statuses = _run(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_an_ingress_entry_made_delivered_goes_red(self, monkeypatch,
                                                    path):
    real = emitter._emit_ct_create

    def create(indent="    ", ct6=False, hook=None):
      return real(indent, ct6, None if hook == "tc_ingress" else hook)
    monkeypatch.setattr(emitter, "_emit_ct_create", create)
    statuses = _run(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DELIVERED_CASES, ids=lambda p: p.stem)
  def test_an_egress_admission_that_never_delivers_goes_red(
      self, monkeypatch, path):
    real = emitter._emit_ct_create

    def create(indent="    ", ct6=False, hook=None):
      out = real(indent, ct6, hook)
      return out.replace("fwl_ct_unmark(_ct_pv, 0x08);",
                         "_ct_pv->packets += 0;")
    monkeypatch.setattr(emitter, "_emit_ct_create", create)
    statuses = _run(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_split_egress_that_loses_what_it_read_goes_red(
      self, monkeypatch):
    # The parse stage's `ct_pend` not carried to the stage that admits:
    # there it reads 0, and the admission inserts (and fails) instead
    # of delivering.
    real = emitter._scratch_members

    def members(zp):
      return [m for m in real(zp) if m[1] != "ct_pend"]

    def unpack(zp):
      out = "".join(f"  {t} {n} = _m->{n};\n" for t, n in members(zp))
      if len(members(zp)) != len(real(zp)):
        out += "  __u8 ct_pend = 0;\n"
      return out
    monkeypatch.setattr(emitter, "_scratch_members", members)
    monkeypatch.setattr(emitter, "_emit_scratch_unpack", unpack)
    statuses = _run(_DIR / "seq_split_egress_delivers_in_a_later_stage.pkt")
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses
