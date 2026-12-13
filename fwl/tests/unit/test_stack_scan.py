"""fwl/tools/stack_scan.py: what it reads, what it compiles, its table."""
import pathlib
import shutil

import pytest

from fwl import bpf_runner
from fwl import stack_budget as sb
from fwl.tools import stack_scan

_POLICY = "endpoints pods\n@tc_ingress(pods)\nallow\n"
_CASE = """\
name: "one"
source_fw: |
  endpoints pods
  @tc_ingress(pods)
  allow
hook: tc_ingress
test_packet:
  builder: tcp(src_ip="10.0.0.1", dst_ip="10.0.0.2", dst_port=80)
expected:
  bpf_action: allow
"""

def test_the_default_sources_are_the_corpus_and_the_examples():
  paths = stack_scan.default_sources()
  suffixes = {p.suffix for p in paths}
  assert suffixes == {".pkt", ".sock", ".fw"}
  assert len(paths) > 2000

def test_a_policy_is_read_from_each_kind_of_file(tmp_path):
  (tmp_path / "a.fw").write_text(_POLICY)
  (tmp_path / "b.pkt").write_text(_CASE)
  (tmp_path / "c.sock").write_text("name: x\nsource_fw: |\n  endpoints p\n")
  (tmp_path / "d.sock").write_text("name: x\n")
  assert stack_scan.policy_text(tmp_path / "a.fw") == _POLICY
  assert stack_scan.policy_text(tmp_path / "b.pkt") == _POLICY
  assert stack_scan.policy_text(tmp_path / "c.sock") == "endpoints p\n"
  assert stack_scan.policy_text(tmp_path / "d.sock") is None

def test_the_plan_compiles_each_distinct_object_once(tmp_path):
  (tmp_path / "a.fw").write_text(_POLICY)
  (tmp_path / "b.pkt").write_text(_CASE)
  (tmp_path / "bad.fw").write_text("drop if\n")
  sources, objects, refused = stack_scan.plan(
      sorted(tmp_path.iterdir()), tmp_path)
  assert refused == ["bad.fw"]
  assert set(objects) == {"a.fw", "b.pkt"}
  # The same text: one source, both policies naming it.
  assert objects["a.fw"] == objects["b.pkt"]
  assert len(sources) == len(objects["a.fw"])

def test_rows_go_deepest_first_and_the_report_names_what_is_over():
  chain = sb.Chain
  measured = {
    "k1": {"6.6": {"p": chain(544, ("p=464", "q=48"))},
           "6.12": {"p": chain(512, ("p=464", "q=48"))}},
    "k2": {"6.6": {"r": chain(96, ("r=70",))},
           "6.12": {"r": chain(80, ("r=70",))}},
    "k3": None,
  }
  objects = {"x.pkt": {"pods.tc_ingress": "k1", "pods.tc_egress": "k3"},
             "y.fw": {"lan": "k2"}}
  table = stack_scan.rows(objects, measured)
  assert [r["bytes"] for r in table] == [544, 512, 96, 80]
  text = stack_scan.report(table, top=1)
  assert text.splitlines() == [
    "Linux 6.6: 1 programs over 512 bytes, of 2",
    "   544 x.pkt pods.tc_ingress p (p=464 -> q=48)",
    "    96 y.fw lan r (r=70)",
    "Linux 6.12: 0 programs over 512 bytes, of 2",
    "   512 x.pkt pods.tc_ingress p (p=464 -> q=48)",
  ]

def test_main_measures_a_policy_and_says_so(tmp_path, capsys):
  if shutil.which("llvm-objdump") is None or shutil.which("clang") is None:
    pytest.skip("clang or llvm-objdump not found")
  (tmp_path / "a.fw").write_text(_POLICY)
  out = tmp_path / "rows.json"
  try:
    rc = stack_scan.main([str(tmp_path / "a.fw"), "-j", "1", "--json",
                          str(out)])
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
  assert rc == 0
  said = capsys.readouterr().out
  assert said.startswith("1 policies, 0 refused by the compiler")
  assert "Linux 6.6: 0 programs over 512 bytes" in said
  assert pathlib.Path(out).read_text().count('"kernel"') >= 2
