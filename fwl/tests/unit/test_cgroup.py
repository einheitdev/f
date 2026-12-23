"""`pkt.cgroup in <table>`: the cgroup v2 of the socket that sent it.

The language (FWL_V04_SPEC.md § pkt.cgroup): a comparison against a
`kind = cgroup` table, true where the packet's socket's cgroup or one of
its ancestors is an entry, read in the rules of a `@tc_egress` block
alone. The emitter walks the socket's cgroups from the root down with
`bpf_skb_ancestor_cgroup_id`; a park's copy event carries a bit for each
cgroup table its rules by name read (the key's padding), which f-l7
reads those rules by (`l7.json`'s `{"field": "pkt.cgroup", "op": "in",
"bit": k}`). The corpus is `corpus/69_cgroup`; here are the walks it
does not show, and a defect planted in each oracle, which must turn its
cases red. The BPF ones need CAP_BPF and skip without it: run them as
root in network, mount and pid namespaces of their own
(CONTRIBUTING.md).
"""
import json
import re
import struct
from pathlib import Path

import pytest

from fwl import analyzer, bpf_runner, emitter, interpreter, l7_abi
from fwl import l7_rules, l7ruleset, parser, pkt, runner, table_entries
from fwl.errors import FwlException

_CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "69_cgroup"
_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

_TWO = """\
table pod_a { kind = cgroup max = 16 source = "/t/pod_a.txt" }
table pod_b { kind = cgroup max = 16 source = "/t/pod_b.txt" }
table names { kind = fqdn max = 16 source = "/t/names.txt" }
endpoints uplink { source_check = off }
@tc_ingress(uplink)
allow
@tc_egress(uplink)
drop if pkt.dst_port == 443 and tls.sni == "node.example"
drop if pkt.cgroup in pod_b and pkt.dst_port == 443 and tls.sni in names
drop if pkt.cgroup in pod_a and pkt.dst_port == 443 and tls.sni in names
drop if pkt.cgroup in pod_b and pkt.dst_port == 853 and tls.present
allow
"""

def _analyze(src: str):
  return analyzer.analyze(parser.parse(src))

def _egress(program):
  return next(zp for zp in program.programs
              if zp.hook.kind == "tc_egress")

def _c(src: str) -> str:
  """The C of a unit's @tc_egress block."""
  return emitter.emit(runner._zone_program(_analyze(src), None,
                                           "tc_egress"))

def _status(case: Path, oracle: str) -> str:
  result = runner.run_case(pkt.load(case))
  return {o.name: o.status for o in result.oracles}[oracle]

def _cases(prefix: str = "") -> list[Path]:
  return sorted(p for p in _CORPUS.glob(f"{prefix}*.pkt")
                if not p.name.startswith("fail_"))

class TestTheLanguage:
  def test_it_is_a_comparison_against_a_cgroup_table(self):
    rule = _egress(_analyze(_TWO)).rules[1]
    cmp = rule.condition.operands[0]
    assert cmp.field.name == "pkt.cgroup" and cmp.op == "in"
    assert cmp.operand.kind == "cgroup" and cmp.operand.resolved == "pod_b"

  def test_a_longer_word_is_not_it(self):
    with pytest.raises(FwlException):
      _analyze("table t { kind = cgroup max = 1 source = \"/t\" }\n"
               "endpoints up\n@tc_egress(up)\ndrop if pkt.cgroups in t\n")

  @pytest.mark.parametrize("decl", [
    "table t { kind = cgroup max = 4 ttl = 60 }",
    "table t { kind = cgroup max = 4 source = \"/t\" value = ident }",
    "table t { kind = cgroup max = 4 source = \"/t\" l7_only = true }",
  ], ids=["learned", "valued", "l7_only"])
  def test_a_cgroup_table_is_a_fed_set(self, decl):
    with pytest.raises(FwlException):
      _analyze(decl + "\nendpoints up\n@tc_egress(up)\n"
               "drop if pkt.cgroup in t\n")

  def test_in_a_helper_it_is_refused(self):
    src = ("table t { kind = cgroup max = 4 source = \"/t\" }\n"
           "endpoints up\n"
           "def g(pkt):\n  if pkt.cgroup in t:\n    drop\n"
           "@tc_egress(up)\ndef f(pkt):\n  g(pkt)\n  allow\n")
    with pytest.raises(FwlException, match="pkt.cgroup in def g"):
      _analyze(src)

  def test_the_tables_a_park_reads_are_in_order_of_first_read(self):
    zp = _egress(_analyze(_TWO))
    assert l7_rules.cgroup_tables(zp) == ["pod_b", "pod_a"]

  def test_a_block_that_holds_nothing_reads_none(self):
    zp = _egress(_analyze(
      "table t { kind = cgroup max = 4 source = \"/t\" }\n"
      "endpoints up\n@tc_egress(up)\ndrop if pkt.cgroup in t\nallow\n"))
    assert l7_rules.cgroup_tables(zp) == []

  def test_more_tables_than_the_event_has_bits_for_are_refused(self):
    n = l7_rules.CGROUP_TABLES_MAX + 1
    decls = "".join(f"table c{i} {{ kind = cgroup max = 4 source = "
                    f"\"/t{i}\" }}\n" for i in range(n))
    rules = "".join(f"drop if pkt.cgroup in c{i} and pkt.dst_port == 443 "
                    f"and tls.sni == \"x{i}.example\"\n" for i in range(n))
    with pytest.raises(FwlException, match="a bit for each of at most 24"):
      _analyze(decls + "endpoints up { source_check = off }\n"
               "@tc_egress(up)\n" + rules + "allow\n")

class TestTheEntries:
  def test_an_id_is_a_u64(self):
    e = table_entries.parse("cgroup", None, "18446744073709551615")
    assert e.key == (1 << 64) - 1
    assert table_entries.key_bytes("cgroup", e.key) == b"\xff" * 8

  @pytest.mark.parametrize("text", ["0", "18446744073709551616", "abc",
                                    "5=7", "-1"])
  def test_what_is_no_cgroup_id_is_refused(self, text):
    with pytest.raises(table_entries.EntryError):
      table_entries.parse("cgroup", None, text)

  def test_the_key_is_host_order(self):
    assert table_entries.key_bytes("cgroup", 0x0102) == struct.pack(
      "=Q", 0x0102)

class TestTheProgram:
  def test_the_walk_reads_every_level_from_the_root(self):
    c = _c("table t { kind = cgroup max = 4 source = \"/t\" }\n"
           "endpoints up\n@tc_egress(up)\ndrop if pkt.cgroup in t\n"
           "allow\n")
    assert "bpf_skb_ancestor_cgroup_id(ctx, l)" in c
    assert re.search(r"for \(int l = 0; l < 16; l\+\+\)", c)
    assert "__type(key, __u64);" in c

  def test_a_park_writes_a_bit_for_each_table_its_rules_read(self):
    c = _c(_TWO)
    tids = {n: i for i, n in enumerate(["pod_a", "pod_b", "names"])}
    assert f"if (fwl_tbl_{tids['pod_b']}_cgroup(ctx)) m |= 1u << 0;" in c
    assert f"if (fwl_tbl_{tids['pod_a']}_cgroup(ctx)) m |= 1u << 1;" in c
    assert "s->ev.key.pad[0] = (__u8)cg;" in c

  def test_a_park_whose_rules_read_none_writes_no_bits(self):
    c = _c("table t { kind = fqdn max = 4 source = \"/t\" }\n"
           "endpoints up { source_check = off }\n@tc_egress(up)\n"
           "drop if pkt.dst_port == 443 and tls.sni in t\nallow\n")
    assert "#define FWL_L7_CGROUPS" not in c
    assert "static __always_inline __u32 fwl_l7_cgroups(" not in c

class TestTheRuleset:
  def test_f_l7_reads_the_bit_and_no_cgroup_table(self):
    rs = l7ruleset.ruleset(_analyze(_TWO))
    assert {t["name"] for t in rs["tables"].values()} == {"names"}
    rules = rs["zones"]["uplink"]["rules"]
    text = json.dumps(rules)
    assert '{"field": "pkt.cgroup", "op": "in", "bit": 0}' in text
    assert '{"field": "pkt.cgroup", "op": "in", "bit": 1}' in text
    leaves = [c for c in rules[2]["when"]["all"]
              if c.get("field") == "pkt.cgroup"]
    assert leaves == [{"field": "pkt.cgroup", "op": "in", "bit": 1}]

  def test_the_event_carries_the_bits_in_the_keys_padding(self):
    raw = bytearray(l7_abi.EVENT_SIZE + 1)
    struct.pack_into("<IBBBB", raw, 0, l7_abi.MAGIC, l7_abi.VERSION,
                     l7_abi.KIND_PENDING, 4, 0)
    struct.pack_into("<H", raw, l7_abi.EVENT_OFFSETS["len"], 1)
    raw[l7_abi.EVENT_CGROUPS_OFFSET:l7_abi.EVENT_CGROUPS_OFFSET + 3] = (
      bytes([0x03, 0x00, 0x80]))
    ev = l7_abi.decode(bytes(raw))
    assert ev.cgroups == 0x800003
    assert l7_abi.EVENT_CGROUPS_OFFSET == 48 + 37

  def test_f_l7_decides_by_the_bits(self):
    zp = _egress(_analyze(_TWO))
    facts = interpreter_facts("b.example")
    wire = {"proto": "tcp", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2",
            "src_port": 4000, "dst_port": 443}
    tables = {"names": ["b.example=1"]}
    assert interpreter.l7_decide(zp, dict(wire, cgroup_bits=0b01),
                                 facts, tables) == (l7_abi.L7_DENY, 1)
    assert interpreter.l7_decide(zp, dict(wire, cgroup_bits=0b10),
                                 facts, tables) == (l7_abi.L7_DENY, 2)
    assert interpreter.l7_decide(zp, dict(wire, cgroup_bits=0),
                                 facts, tables) == (l7_abi.L7_ALLOW, 4)

def interpreter_facts(sni):
  from fwl import l7_standin  # pylint: disable=import-outside-toplevel
  return l7_standin.Facts(tls_present=True, sni=sni)

class TestTheCaseFormat:
  def test_the_chain_goes_into_every_packet(self):
    case = pkt.load(_CORPUS / "seq_a_pods_flows_held_by_its_cgroup.pkt")
    assert case.socket_cgroups == (100, 200, 300)
    assert all(s.packet.fields["cgroups"] == (100, 200, 300)
               for s in case.sequence)

  def test_no_chain_is_no_socket(self):
    case = pkt.load(_CORPUS / "pass_no_socket.pkt")
    assert case.socket_cgroups is None
    assert "cgroups" not in case.packet.fields

  @pytest.mark.parametrize("chain,hook", [
    ("[]", "tc_egress"), ("[1, 5]", "tc_egress"), ("[5, 5]", "tc_egress"),
    ("[0]", "tc_egress"), ("[5]", "tc_ingress"),
    (str(list(range(2, 18))), "tc_egress"),
  ], ids=["empty", "root", "twice", "zero", "ingress", "deep"])
  def test_what_is_no_chain_is_refused(self, tmp_path, chain, hook):
    text = (_CORPUS / "drop_the_sockets_own_cgroup.pkt").read_text()
    text = text.replace("socket_cgroups: [100, 200, 300]",
                        f"socket_cgroups: {chain}")
    text = text.replace("hook: tc_egress", f"hook: {hook}")
    p = tmp_path / "c.pkt"
    p.write_text(text)
    with pytest.raises(ValueError, match="socket_cgroups"):
      pkt.load(p)

class TestTheBpfOraclesIds:
  def test_its_own_cgroups_are_the_directories_inodes(self, tmp_path):
    proc = tmp_path / "cgroup"
    proc.write_text("0::/a.slice/b.scope\n")
    (tmp_path / "root" / "a.slice" / "b.scope").mkdir(parents=True)
    own = runner.own_cgroups(str(proc), str(tmp_path / "root"))
    assert own == [(tmp_path / "root" / "a.slice").stat().st_ino,
                   (tmp_path / "root" / "a.slice" / "b.scope").stat().st_ino]

  def test_without_cgroup_v2_there_are_none(self, tmp_path):
    proc = tmp_path / "cgroup"
    proc.write_text("12:cpu,cpuacct:/a\n")
    assert runner.own_cgroups(str(proc), str(tmp_path)) == []
    assert runner.own_cgroups(str(tmp_path / "missing")) == []

  def test_the_chain_is_matched_from_its_leaf(self):
    m = runner.cgroup_map((100, 200), [7, 8, 9], {100, 200, 300})
    assert m[100] == 8 and m[200] == 9
    assert m[300] not in (7, 8, 9)

  def test_with_no_socket_every_id_is_foreign(self):
    m = runner.cgroup_map(None, [7, 8], {100, 200})
    assert not set(m.values()) & {7, 8}
    assert len(set(m.values())) == 2

  def test_a_chain_deeper_than_its_own_is_refused(self):
    with pytest.raises(ValueError, match="3 levels"):
      runner.cgroup_map((1, 2, 3), [7, 8], set())

class TestPlantedDefects:
  @pytest.mark.parametrize("case", _cases(), ids=lambda p: p.stem)
  def test_the_interpreter_passes(self, case):
    assert _status(case, "interpreter") == "pass"

  @pytest.mark.parametrize("case", _cases("drop_the") + _cases("drop_an")
                           + _cases("edge_"), ids=lambda p: p.stem)
  def test_an_interpreter_that_reads_no_cgroup_fails_them(
      self, case, monkeypatch):
    monkeypatch.setattr(interpreter, "_cgroup_in", lambda *a: False)
    assert _status(case, "interpreter") == "fail"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", _cases(), ids=lambda p: p.stem)
  def test_bpf_passes(self, case):
    assert _status(case, "bpf") == "pass"

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("case", _cases("drop_an") + _cases("edge_"),
                           ids=lambda p: p.stem)
  def test_a_walk_that_reads_only_the_sockets_own_fails_them(
      self, case, monkeypatch):
    monkeypatch.setattr(emitter, "_CGROUP_WALK", emitter._CGROUP_WALK.replace(
      "bpf_skb_ancestor_cgroup_id(ctx, l)",
      "(l ? 0 : bpf_skb_cgroup_id(ctx))"))
    assert _status(case, "bpf") == "fail"

  @_SKIP_NO_BPF
  def test_a_park_that_writes_no_bits_fails_the_two_tables(
      self, monkeypatch):
    monkeypatch.setattr(emitter, "_l7_cgroups_helper", lambda zp: "")
    assert _status(_CORPUS / "seq_two_tables_two_bits.pkt", "bpf") == "fail"

  @_SKIP_NO_BPF
  def test_the_seeds_written_as_the_case_wrote_them_fail_them(
      self, monkeypatch):
    monkeypatch.setattr(runner, "_bpf_cgroup_tables",
                        lambda program, case: dict(case.table_data or {}))
    assert _status(_CORPUS / "drop_the_sockets_own_cgroup.pkt",
                   "bpf") == "fail"

class TestShallowCgroup:
  """The BPF oracle skips a case deeper than this process's cgroup."""

  def test_a_chain_deeper_than_the_process_is_skipped(self):
    case = type("C", (), {"socket_cgroups": (1, 2, 3)})()
    why = runner._shallow_cgroup(case, own=[])
    assert why and "3 levels" in why and "0 below the root" in why

  def test_a_chain_that_fits_runs(self):
    case = type("C", (), {"socket_cgroups": (1, 2)})()
    assert runner._shallow_cgroup(case, own=[7, 8, 9]) is None

  def test_no_chain_runs(self):
    case = type("C", (), {"socket_cgroups": ()})()
    assert runner._shallow_cgroup(case, own=[]) is None
