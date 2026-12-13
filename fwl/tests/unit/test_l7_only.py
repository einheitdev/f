"""Tables f-l7 alone reads (`l7_only = true`; docs/FWL_V04_SPEC.md §
Layer 7, "Tables f-l7 alone reads").

Such a table is read only by `in`, in the packet part of an L7 rule, in
a conjunct of its own; the datapath reads that conjunct as true (the
hold predicate, and a pending connection's handshake), has no map of
the table, and f-l7 reads it from its file when it decides. So a block
can tell any number of sets of sources apart by name for no map at
all: what the Kubernetes agent writes for FQDNPolicy's `tls`."""
import pytest

from fwl import analyzer, cli, emitter, l7_rules, l7ruleset, parser
from fwl import interpreter, l7_abi, l7_standin, runner
from fwl.errors import FwlException

TABLES = """\
table srcs_a { kind = cidr4 max = 64 source = "/t/a.txt" l7_only = true }
table srcs_b { kind = cidr4 max = 64 source = "/t/b.txt" l7_only = true }
table names_a { kind = fqdn max = 64 source = "/t/na.txt" }
table names_b { kind = fqdn max = 64 source = "/t/nb.txt" }
table held { kind = port max = 64 source = "/t/p.txt" }
"""
BLOCK = """\
endpoints pods { source_check = off }

@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
allow if pkt.dst_port in held and pkt.src_ip in srcs_a and tls.sni in names_a
allow if pkt.dst_port in held and pkt.src_ip in srcs_b and tls.sni in names_b
drop
"""


def _analyze(text: str):
  return analyzer.analyze(parser.parse(text))


def _refused(text: str) -> str:
  with pytest.raises(FwlException) as exc:
    _analyze(text)
  return exc.value.error.message


def _program():
  return _analyze(TABLES + BLOCK)


class TestDeclaration:
  def test_an_address_or_port_set_takes_it(self):
    prog = parser.parse(TABLES + BLOCK)
    by = {t.name: t for t in prog.tables}
    assert by["srcs_a"].l7_only and not by["held"].l7_only

  @pytest.mark.parametrize("decl", [
    'table t { kind = fqdn max = 4 source = "/x" l7_only = true }',
    'table t { kind = ident max = 4 source = "/x" l7_only = true }',
    ('table t { kind = cidr4 value = ident max = 4 source = "/x" '
     'l7_only = true }'),
    'table t { kind = ipv4 max = 4 ttl = 60 l7_only = true }',
  ])
  def test_anything_else_is_refused(self, decl):
    with pytest.raises(FwlException) as exc:
      parser.parse(decl + "\n" + BLOCK)
    assert "l7_only" in exc.value.error.message

  def test_a_value_that_is_not_a_bool_is_refused(self):
    with pytest.raises(FwlException) as exc:
      parser.parse('table t { kind = cidr4 max = 4 source = "/x" '
                   'l7_only = yes }\n' + BLOCK)
    assert "'l7_only = true' or 'l7_only = false'" in (
      exc.value.error.message)


class TestWhereItIsRead:
  def test_outside_an_l7_rule_is_refused(self):
    msg = _refused(TABLES + BLOCK.replace(
      "drop\n", "drop if pkt.src_ip in srcs_a\ndrop\n"))
    assert "l7_only" in msg and "reads no tls.* or http.* field" in msg

  def test_above_the_park_is_refused(self):
    msg = _refused(TABLES + BLOCK.replace(
      "allow if conntrack", "drop if pkt.src_ip in srcs_a\nallow if "
      "conntrack", 1))
    assert "l7_only" in msg

  def test_under_not_is_refused(self):
    msg = _refused(TABLES + BLOCK.replace(
      "pkt.src_ip in srcs_a", "not (pkt.src_ip in srcs_a)"))
    assert "in a conjunct of its own" in msg

  def test_mixed_with_another_read_is_refused(self):
    msg = _refused(TABLES + BLOCK.replace(
      "pkt.src_ip in srcs_a", "(pkt.src_ip in srcs_a or pkt.dst_port == 8)"))
    assert "in a conjunct of its own" in msg

  def test_an_or_of_such_reads_is_taken(self):
    text = TABLES + BLOCK.replace(
      "pkt.src_ip in srcs_a", "(pkt.src_ip in srcs_a or pkt.src_ip in "
      "srcs_b)")
    _analyze(text)

  def test_it_does_not_bound_the_ports_held(self):
    text = (TABLES + 'table p2 { kind = port max = 4 source = "/x" '
            'l7_only = true }\n' + BLOCK.replace(
              "pkt.dst_port in held and pkt.src_ip in srcs_a",
              "pkt.dst_port in p2 and pkt.src_ip in srcs_a"))
    assert "names its ports" in _refused(text)


class TestTheDatapath:
  def test_the_hold_reads_the_ports_alone(self):
    prog = _program()
    zp = next(z for z in prog.programs if z.l7_park is not None)
    hold = zp.l7_park.hold
    names = {n.operand.resolved for n in l7_rules.walk(hold)
             if hasattr(n, "operand") and hasattr(n.operand, "resolved")}
    assert names == {"held"}

  def test_no_map_and_not_referenced(self):
    prog = _program()
    files = emitter.emit_bundle(prog)
    src = files["pods.tc_ingress.bpf.c"]
    ids = analyzer.table_map_id(prog)
    for t in ("srcs_a", "srcs_b", "names_a", "names_b"):
      assert f"fwl_tbl_{ids[t]} " not in src, t
    assert f"fwl_tbl_{ids['held']}" in src
    tables = cli._manifest_tables(prog)["tables"]
    assert not tables["srcs_a"]["referenced"]
    assert tables["held"]["referenced"]
    assert set(emitter.table_map_names(prog)) == {f"fwl_tbl_{ids['held']}"}

  def test_f_l7_is_given_it(self):
    doc = l7ruleset.ruleset(_program(), TABLES + BLOCK)
    given = {t["name"] for t in doc["tables"].values()}
    assert {"srcs_a", "srcs_b", "names_a", "names_b", "held"} <= given
    first = doc["zones"]["pods"]["rules"][0]["when"]["all"]
    assert {"field": "pkt.src_ip", "op": "in_table",
            "table": analyzer.table_map_id(_program())["srcs_a"]} in first


class TestTheDecision:
  def test_each_source_by_its_own_names(self):
    prog = _program()
    zp = next(z for z in prog.programs if z.l7_park is not None)
    tables = runner._canonical_tables(prog, {
      "srcs_a": ["10.0.0.1/32"], "srcs_b": ["10.0.0.2/32"],
      "names_a": ["a.example=1"], "names_b": ["b.example=2"],
      "held": ["443"]})

    def decide(src, sni):
      wire = {"proto": "tcp", "src_ip": src, "dst_ip": "203.0.113.9",
              "src_port": 40000, "dst_port": 443}
      return interpreter.l7_decide(
        zp, wire, l7_standin.Facts(tls_present=True, sni=sni), tables)
    allow, deny = l7_abi.L7_ALLOW, l7_abi.L7_DENY
    assert decide("10.0.0.1", "a.example") == (allow, 0)
    assert decide("10.0.0.1", "b.example") == (deny, 2)
    assert decide("10.0.0.2", "b.example") == (allow, 1)
    assert decide("10.0.0.2", "a.example") == (deny, 2)
    # A source in no set: held all the same (the datapath reads the
    # sets as true), and dropped by the rule after them.
    assert decide("10.0.0.3", "a.example") == (deny, 2)
