"""Tables that carry identities, and tables keyed by exact values.

RELEASE_GAP_MAP.md IV-A1/IV-A2: an ipcache maps an address to the u32
identity of what is behind it (`value = ident`), `ident(pkt.src_ip,
ipcache)` reads it, and a selector is a table keyed by identities
(`kind = ident`). These tests hold the compiler's half: what parses,
what is refused and why, what the emitted maps look like, and what the
manifest tells `fd`. The corpus in `29_identities` holds the
behaviour, against all three oracles.
"""
import ipaddress
import json

import pytest
from click.testing import CliRunner

from fwl import analyzer, ast, cli, emitter, parser, pkt, rulemeta
from fwl import table_entries as te
from fwl.errors import FwlException

_IPCACHE = (
  "table ipcache {\n"
  "  kind = cidr4\n"
  "  value = ident\n"
  "  max = 64\n"
  '  source = "/var/lib/f/tables/ipcache.txt"\n'
  "  writable = true\n"
  "}\n"
  "table sel {\n"
  "  kind = ident\n"
  "  max = 32\n"
  '  source = "/var/lib/f/tables/sel.txt"\n'
  "  writable = true\n"
  "}\n"
)

def _compile(rules: str, tables: str = _IPCACHE):
  return analyzer.analyze(parser.parse(tables + "@xdp(eth0)\n" + rules))

def _refused(rules: str, tables: str = _IPCACHE) -> str:
  with pytest.raises(FwlException) as exc:
    _compile(rules, tables)
  return exc.value.error.message

class TestTheDeclaration:
  """`value` and the new kinds."""

  def test_a_value_table_says_so(self):
    program = parser.parse(_IPCACHE + "@xdp(eth0)\nallow\n")
    assert program.tables[0].value == "ident"
    assert program.tables[1].kind == "ident"
    assert program.tables[1].value is None

  @pytest.mark.parametrize("kind", ["cidr4", "cidr6", "ipv4", "ipv6"])
  def test_every_address_kind_may_carry_a_value(self, kind):
    src = (f"table t {{\n kind = {kind}\n value = ident\n max = 4\n"
           f' source = "/t"\n}}\n@xdp(eth0)\nallow\n')
    assert parser.parse(src).tables[0].value == "ident"

  @pytest.mark.parametrize("kind", ["ident", "port"])
  def test_a_scalar_kind_may_not(self, kind):
    src = (f"table t {{\n kind = {kind}\n value = ident\n max = 4\n"
           f' source = "/t"\n}}\n@xdp(eth0)\nallow\n')
    with pytest.raises(FwlException) as exc:
      parser.parse(src)
    assert "keyed by an address" in exc.value.error.message

  def test_ident_is_reserved_but_its_neighbours_are_not(self):
    # `identity` and `ident_x` must still be counter and zone names.
    program = parser.parse(
      "@xdp(eth0)\ncount identity if pkt.proto == tcp\n"
      "count ident_x if pkt.proto == udp\ndefault allow\n"
    )
    assert len(program.rules) == 2

  def test_a_scalar_kind_cannot_be_learned(self):
    src = ("table t {\n kind = ident\n max = 4\n ttl = 60\n}\n"
           "@xdp(eth0)\nallow\n")
    with pytest.raises(FwlException) as exc:
      parser.parse(src)
    assert "remember an address" in exc.value.error.message

class TestTheRead:
  """`ident(<address>, <table>)` and what it may be compared with."""

  def test_the_lookup_is_resolved_like_any_table(self):
    program = _compile("allow if ident(pkt.src_ip, ipcache) in sel\n"
                       "default drop\n")
    cmp = program.programs[0].rules[0].condition
    assert cmp.lookup.resolved == "ipcache"
    assert cmp.lookup.value == "ident"
    assert cmp.operand.kind == "ident"
    # The address field stays the comparison's field, so every walk
    # that decides what the program parses still sees it.
    assert cmp.field.name == ast.FIELD_SRC_IP

  def test_an_alias_reads_the_same_table(self):
    program = _compile(
      "allow if ident(pkt.src_ip, cache) == 7\ndefault drop\n",
      _IPCACHE + "table cache = ipcache\n",
    )
    cmp = program.programs[0].rules[0].condition
    assert cmp.lookup.resolved == "ipcache"

  def test_an_undeclared_table_is_refused(self):
    assert "unknown table 'nope'" in _refused(
      "allow if ident(pkt.src_ip, nope) == 1\ndefault drop\n"
    )

  @pytest.mark.parametrize("op", ["<", ">", "<=", ">="])
  def test_ordered_comparisons_are_refused(self, op):
    msg = _refused(f"allow if ident(pkt.src_ip, ipcache) {op} 5\n"
                   "default drop\n")
    assert "label, not a quantity" in msg

  def test_a_list_must_hold_integers(self):
    msg = _refused("allow if ident(pkt.src_ip, ipcache) in [1, tcp]\n"
                   "default drop\n")
    assert "an identity compares with" in msg

  def test_a_table_with_no_values_has_nothing_to_read(self):
    msg = _refused("allow if ident(pkt.src_ip, sel) == 1\ndefault drop\n")
    assert "holds no values" in msg

  def test_an_unused_selector_still_warns(self):
    program = _compile(
      "allow if ident(pkt.src_ip, ipcache) == 1\ndefault drop\n"
    )
    assert any("'sel' is declared but never matched" in w.message
               for w in program.warnings)

  def test_a_tier2_body_may_read_an_identity(self):
    program = _compile(
      "def f(pkt):\n  if ident(pkt.dst_ip, ipcache) in sel:\n"
      "    allow\n  drop\n"
    )
    assert program.programs[0].function is not None

class TestTheEmittedMaps:
  """One map per table, of the kind's shape."""

  def _c(self, rules, tables=_IPCACHE):
    return emitter.emit(_compile(rules, tables))

  def test_a_value_trie_holds_a_u32_and_a_miss_reads_zero(self):
    c = self._c("allow if ident(pkt.src_ip, ipcache) in sel\n"
                "default drop\n")
    trie = c[c.index("BPF_MAP_TYPE_LPM_TRIE"):]
    assert "__type(value, __u32);" in trie.split("SEC")[0]
    assert "fwl_tbl_0_ident_v4(__u32 ip)" in c
    assert f"return v ? *v : {ast.IDENT_MISS}u;" in c

  def test_a_selector_is_a_hash_on_a_u32(self):
    c = self._c("allow if ident(pkt.src_ip, ipcache) in sel\n"
                "default drop\n")
    sel = c[c.index("} fwl_tbl_0 SEC"):]
    sel = sel[sel.index("struct {"):sel.index("} fwl_tbl_1 SEC")]
    assert "BPF_MAP_TYPE_HASH" in sel
    assert "__type(key, __u32);" in sel
    assert "__type(value, __u8);" in sel
    assert "BPF_F_NO_PREALLOC" not in sel

  def test_the_read_is_gated_on_the_address_and_done_once(self):
    c = self._c("allow if ident(pkt.src_ip, ipcache) in [1, 2, 3]\n"
                "default drop\n")
    line = next(ln for ln in c.splitlines() if "_fwl_id ==" in ln)
    assert line.count("fwl_tbl_0_ident_v4(") == 1
    assert "(v4_ok && ({ __u32 _fwl_id" in line

  def test_a_v6_value_trie_reads_with_both_halves(self):
    tables = ("table c6 {\n kind = cidr6\n value = ident\n max = 4\n"
              ' source = "/c6"\n}\n')
    c = self._c("allow if ident(pkt.src_ip6, c6) == 9\ndefault drop\n",
                tables)
    assert "fwl_tbl_0_ident_v6(src_ip6_hi, src_ip6_lo)" in c
    assert "(v6_ok && ({ __u32 _fwl_id" in c

  def test_a_fed_exact_address_set_is_a_hash_not_a_learned_table(self):
    # This used to crash the compiler: every kind = ipv4 table was
    # taken to be written by rules, and a fed one has no ttl.
    tables = ('table h {\n kind = ipv4\n max = 4\n source = "/h"\n}\n')
    c = self._c("drop if pkt.src_ip in h\ndefault allow\n", tables)
    assert "fwl_tbl_0" in c and "fwl_lrn_" not in c
    assert "BPF_MAP_TYPE_HASH" in c and "bpf_ktime_get_ns" not in c

  def test_a_port_table_is_a_hash_on_a_u16(self):
    tables = ('table p {\n kind = port\n max = 4\n source = "/p"\n}\n')
    c = self._c("allow if pkt.proto == tcp and pkt.dst_port in p\n"
                "default drop\n", tables)
    assert "__type(key, __u16);" in c
    assert "(l4_ok && fwl_tbl_0_port(dst_port))" in c

class TestTheSplitter:
  """The stage budget counts the identity read as a lookup."""

  def test_an_ident_read_is_a_lookup_and_a_selector_another(self):
    from fwl import splitter
    program = _compile(
      "allow if ident(pkt.src_ip, ipcache) in sel\n"
      "allow if ident(pkt.src_ip, ipcache) == 1\n"
      "allow if pkt.src_ip in ipcache\n"
      "default drop\n"
    )
    rules = program.programs[0].rules
    base = splitter.rule_cost(rules[2]) - splitter.GEOIP_INSTR
    assert splitter.rule_cost(rules[0]) == base + 2 * splitter.GEOIP_INSTR
    assert splitter.rule_cost(rules[1]) == base + splitter.GEOIP_INSTR


class TestTheManifest:
  """What `fd` is told about each table."""

  def test_a_value_table_names_its_value_and_a_set_does_not(self, tmp_path):
    src = tmp_path / "p.fw"
    src.write_text(_IPCACHE + "@xdp(eth0)\n"
                   "allow if ident(pkt.src_ip, ipcache) in sel\n"
                   "default drop\n")
    out = tmp_path / "b"
    r = CliRunner().invoke(cli.main, ["compile", str(src), "--bundle",
                                      str(out)])
    assert r.exit_code == 0, r.output
    tables = json.loads((out / "manifest.json").read_text())["tables"]
    assert tables["ipcache"]["value"] == "ident"
    assert tables["ipcache"]["kind"] == "cidr4"
    assert "value" not in tables["sel"]
    assert tables["sel"]["kind"] == "ident"
    assert tables["sel"]["referenced"] is True

class TestTheRuleText:
  """The rendered rule reads like the source line."""

  def test_rulemeta_renders_the_read(self):
    program = _compile("allow if ident(pkt.src_ip, ipcache) in sel\n"
                       "default drop\n")
    cond = program.programs[0].rules[0].condition
    assert rulemeta.render_condition(cond) == (
      "ident(pkt.src_ip, ipcache) in sel"
    )

class TestTheEntryModel:
  """`table_entries`: one reading of an entry for every oracle."""

  def test_both_spellings_of_a_value(self):
    assert te.split("10.0.0.5/32=7") == ("10.0.0.5/32", "7")
    assert te.split("10.0.0.5/32 7") == ("10.0.0.5/32", "7")
    assert te.split("10.0.0.5") == ("10.0.0.5", None)

  def test_a_value_table_needs_a_nonzero_value(self):
    with pytest.raises(te.EntryError):
      te.parse("cidr4", True, "10.0.0.0/8")
    with pytest.raises(te.EntryError, match="what a miss reads"):
      te.parse("cidr4", True, "10.0.0.0/8=0")
    with pytest.raises(te.EntryError):
      te.parse("cidr4", False, "10.0.0.0/8=5")

  def test_an_exact_kind_holds_only_hosts(self):
    assert te.parse("ipv4", False, "10.0.0.1/32").key == (
      ipaddress.ip_network("10.0.0.1/32")
    )
    with pytest.raises(te.EntryError, match="single addresses"):
      te.parse("ipv4", False, "10.0.0.0/24")

  def test_scalars_and_their_ranges(self):
    assert te.parse("ident", False, "0x10").key == 16
    assert te.parse("port", False, "443").key == 443
    with pytest.raises(te.EntryError):
      te.parse("port", False, "65536")
    with pytest.raises(te.EntryError):
      te.parse("ident", False, "10.0.0.1")
    with pytest.raises(te.EntryError):
      te.parse("cidr4", False, "1234")

  def test_the_other_family_is_ignored_not_refused(self):
    assert te.parse("cidr4", False, "2001:db8::/32") is None

  def test_lookup_is_longest_prefix(self):
    entries = [te.parse("cidr4", True, "10.0.0.0/8=1"),
               te.parse("cidr4", True, "10.1.0.0/16=2"),
               te.parse("cidr4", True, "0.0.0.0/0=3")]
    addr = int(ipaddress.ip_address("10.1.2.3"))
    assert te.lookup("cidr4", entries, addr).value == 2
    addr = int(ipaddress.ip_address("10.2.0.1"))
    assert te.lookup("cidr4", entries, addr).value == 1
    addr = int(ipaddress.ip_address("192.0.2.1"))
    assert te.lookup("cidr4", entries, addr).value == 3

  def test_canonical_text(self):
    assert te.text("cidr4", te.parse("cidr4", True, "10.0.0.5/24 7")) == (
      "10.0.0.0/24=7"
    )
    assert te.text("ipv4", te.parse("ipv4", False, "10.0.0.5")) == (
      "10.0.0.5"
    )

class TestThePktFormat:
  """A `.pkt` may seed and write identities."""

  def _load(self, tmp_path, data):
    path = tmp_path / "c.pkt"
    path.write_text(
      'name: "x"\nsource_fw: |\n  @xdp(eth0)\n  allow\n'
      f"table_data:\n{data}"
      'test_packet:\n  builder: tcp(src_ip="10.0.0.1")\n'
      "expected:\n  bpf_action: allow\n"
    )
    return pkt.load(path)

  def test_integers_and_values_load(self, tmp_path):
    case = self._load(tmp_path, '  sel: [1234, 0]\n'
                                '  c: ["10.0.0.0/8=7", "10.1.0.0/16 8"]\n')
    assert case.table_data == {
      "sel": ["1234", "0"], "c": ["10.0.0.0/8=7", "10.1.0.0/16 8"],
    }

  # An integer key past 64 bits: no table's (a cgroup id is the widest).
  @pytest.mark.parametrize("bad", ['["nope"]', '["10.0.0.0/8=x"]',
                                   "[18446744073709551616]"])
  def test_what_no_table_could_hold_is_refused(self, tmp_path, bad):
    with pytest.raises(ValueError):
      self._load(tmp_path, f"  t: {bad}\n")
