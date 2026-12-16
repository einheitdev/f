"""The verifier's instruction count (`fwl/insn_budget.py`).

The parsing of `struct bpf_prog_info` and the bound need nothing; the
load needs CAP_BPF and skips without it. It loads a bundle's object,
whose maps carry LIBBPF_PIN_BY_NAME, and checks that nothing was
pinned: run it as root in a mount namespace with a private bpffs
(CONTRIBUTING.md, "Tests that need root").
"""
import os
import pathlib

import pytest

from fwl import analyzer, bpf_runner, emitter, parser
from fwl import insn_budget as ib

_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")


def test_verified_insns_is_read_where_the_kernel_writes_it():
  info = bytearray(232)
  info[216:220] = (506_732).to_bytes(4, "little")
  # The field after it is not read.
  info[220:224] = b"\xff\xff\xff\xff"
  assert ib.verified_insns_of(bytes(info)) == 506_732
  # A kernel that filled less than the field (before 5.16) said nothing.
  assert ib.verified_insns_of(bytes(info[:216])) == 0


def test_the_bound_is_sixty_percent_of_the_limit():
  assert ib.LIMIT == 1_000_000
  assert ib.HEADROOM == 0.6
  measured = {
    "uplink.tc_egress": {"fwl_tc_egress": ib.Program("fwl_tc_egress",
                                                     600_001)},
    "pods.tc_ingress": {"fwl_tc_ingress": ib.Program("fwl_tc_ingress",
                                                     600_000)}}
  lines = ib.over(measured)
  assert len(lines) == 1
  assert lines[0].startswith("uplink.tc_egress fwl_tc_egress: 600,001")
  assert "60% of 1,000,000" in lines[0]
  assert ib.over(measured, headroom=0.5)[0].startswith("pods.tc_ingress")


def test_without_the_privilege_it_says_so(monkeypatch, tmp_path):
  monkeypatch.setattr(bpf_runner, "_can_load_bpf", lambda: False)
  with pytest.raises(bpf_runner.BpfUnavailable):
    ib.verified(tmp_path / "x.bpf.o")


_BUNDLE = """\
endpoints pods
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related]
drop if pkt.proto == tcp and pkt.dst_port == 23
allow
"""


@_SKIP_NO_BPF
def test_a_bundles_object_loads_counted_and_pins_nothing(tmp_path):
  files = emitter.emit_bundle(analyzer.analyze(parser.parse(_BUNDLE)))
  name, src = next((n, s) for n, s in sorted(files.items())
                   if n.endswith(".bpf.c"))
  assert "LIBBPF_PIN_BY_NAME" in src
  for n, s in files.items():
    if not n.endswith(".bpf.c"):
      (tmp_path / n).write_text(s)
  pins = pathlib.Path("/sys/fs/bpf")
  before = set(os.listdir(pins)) if pins.is_dir() else set()
  with bpf_runner.compile_c(src, work_dir=tmp_path) as c:
    got = ib.verified(c.obj_path)
  assert got, name
  for prog in got.values():
    # Every path of the rules and the conntrack probe, at least.
    assert 10 < prog.insns < ib.LIMIT
  after = set(os.listdir(pins)) if pins.is_dir() else set()
  assert after == before
