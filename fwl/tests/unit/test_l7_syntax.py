"""The Layer 7 syntax: the fields, the operators, `l7`, the zone
attributes, and every refusal with its message (LAYER7_PHASE1.md
milestone 2; docs/FWL_V04_SPEC.md § Layer 7)."""
import pytest

from fwl import analyzer, ast, parser
from fwl.errors import FwlException

ZONES = "zone lan = [lan0]\nzone wan = [wan0]\nzone dmz = [dmz0]\n"


def _rules(text: str) -> list:
  return parser.parse(text).programs[0].rules


def _compile(body: str, zones: str = ZONES, tables: str = ""):
  return analyzer.analyze(parser.parse(f"{tables}{zones}@xdp(lan)\n{body}"))


def _refused(body: str, zones: str = ZONES, tables: str = "") -> str:
  with pytest.raises(FwlException) as exc:
    _compile(body, zones, tables)
  return exc.value.error.message


class TestParse:
  @pytest.mark.parametrize("text,field,op,value", [
    ('tls.sni == "a.example"', "tls.sni", "==", "a.example"),
    ('tls.sni != "a.example"', "tls.sni", "!=", "a.example"),
    ('http.host ends_with ".x.example"', "http.host", "ends_with",
     ".x.example"),
    ('tls.alpn contains "h2"', "tls.alpn", "contains", "h2"),
    ("tls.ech == present", "tls.ech", "==", "present"),
    ("tls.ech != none", "tls.ech", "!=", "none"),
    ("tls.present", "tls.present", "is", None),
    ("http.present", "http.present", "is", None),
  ])
  def test_comparisons(self, text, field, op, value):
    (rule,) = _rules(f"@xdp(x)\ndrop if {text}\n")
    cmp = rule.condition
    assert isinstance(cmp, ast.L7Compare)
    assert (cmp.field, cmp.op, cmp.value) == (field, op, value)

  def test_in_a_table(self):
    (rule,) = _rules("@xdp(x)\ndrop if tls.sni in blocked\n")
    assert rule.condition.op == "in"
    assert rule.condition.table.name == "blocked"

  def test_not_and_or_around_l7_fields(self):
    (rule,) = _rules(
      '@xdp(x)\ndrop if pkt.dst_port == 443 and (not tls.present or '
      'tls.alpn contains "h2")\n')
    and_op = rule.condition
    assert isinstance(and_op, ast.AndOp)
    assert isinstance(and_op.operands[1], ast.OrOp)

  def test_l7_in_a_rule_is_the_hold(self):
    (rule,) = _rules(
      "@xdp(x)\nallow if conntrack(pkt).state in [established] and not l7\n")
    assert isinstance(rule.condition.operands[1].inner, ast.L7Held)

  def test_l7_is_not_reserved(self):
    prog = parser.parse("zone l7 = [e0]\n@xdp(l7)\ncount l7\nallow\n")
    assert prog.zones[0].name == "l7"

  def test_ends_with_and_contains_stay_names_elsewhere(self):
    prog = parser.parse("zone ends_withx = [e0]\n@xdp(ends_withx)\nallow\n")
    assert prog.zones[0].name == "ends_withx"

  def test_zone_attributes(self):
    prog = parser.parse(
      "zone lan = [lan0] { l7_unavailable = bypass l7_names = all }\n"
      "@xdp(lan)\nallow\n")
    z = prog.zones[0]
    assert z.l7_bypass and z.l7_names_all

  def test_zone_attributes_default(self):
    z = parser.parse("zone lan = [lan0]\n@xdp(lan)\nallow\n").zones[0]
    assert not z.l7_bypass and not z.l7_names_all

  @pytest.mark.parametrize("attr,word", [
    ("l7_unavailable = open", "closed"), ("l7_names = some", "drops")])
  def test_zone_attribute_values_refused(self, attr, word):
    with pytest.raises(FwlException) as exc:
      parser.parse(f"zone lan = [lan0] {{ {attr} }}\n@xdp(lan)\nallow\n")
    assert word in exc.value.error.message


class TestAccepted:
  def test_a_gateway(self):
    prog = _compile(
      "masquerade\n"
      'drop if pkt.proto == tcp and pkt.dst_port == 443 and tls.sni == '
      '"www.tiktok.com"\n'
      'drop if pkt.dst_port == 80 and http.host ends_with ".tiktok.com"\n'
      "drop if pkt.proto == udp and pkt.dst_port == 443\n"
      "redirect to wan\n")
    park = prog.programs[0].l7_park
    assert park is not None and park.position == 1 and park.dispatch

  @pytest.mark.parametrize("ports", [
    "pkt.dst_port == 443", "pkt.dst_port in [80, 443]",
    "pkt.dst_port in 8000..8099", "pkt.dst_port in webports"])
  def test_port_bounds(self, ports):
    tables = 'table webports { kind = port max = 4 source = "/p" }\n'
    _compile(f'drop if {ports} and tls.sni == "a.example"\n',
             tables=tables)

  def test_names_are_normalised_before_the_check(self):
    _compile('drop if pkt.dst_port == 443 and tls.sni == "A.Example."\n')

  def test_reject_is_a_deny(self):
    _compile('reject if pkt.dst_port == 443 and tls.sni == "a.example"\n')


class TestRefused:
  @pytest.mark.parametrize("body,want", [
    ('drop if tls.sni == "a.example"\n', "65,536 TCP ports"),
    ('drop if pkt.dst_port > 1024 and tls.sni == "a.example"\n',
     "64,511 TCP ports"),
    ('drop if pkt.dst_port != 22 and tls.sni == "a.example"\n',
     "65,535 TCP ports"),
    ('drop if pkt.proto == udp and pkt.dst_port == 443 and tls.sni == '
     '"a.example"\n', "QUIC"),
    ('drop if pkt.dst_port == 443 and pkt.tcp.syn and tls.sni == '
     '"a.example"\n', "per-packet and per-flow do not mix: pkt.tcp.syn"),
    ('drop if pkt.dst_port == 443 and conntrack(pkt).state == new and '
     'tls.sni == "a.example"\n', "conntrack(pkt).state"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example" limited by '
     'rate_limit(5, per=src_ip)\n', "rate limit"),
    ('drop if pkt.dst_port == 443 and (tls.sni == "a.example" or '
     'pkt.src_port == 5)\n', "in one `or` or `not`"),
    ('log if pkt.dst_port == 443 and tls.sni == "a.example"\n',
     "allow, drop, reject or redirect"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
     "drop if pkt.ttl < 3\n", "move the test above"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
     "masquerade\nallow\n", "move it above line"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
     "count hits\nallow\n", "move it above line"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
     "allow if pkt.proto == tcp limited by rate_limit(5, per=src_ip)\n",
     "rate limit"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
     "drop if pkt.src_ip in geoip(RU)\n", "cannot evaluate"),
    ('drop if pkt.dst_port == 443 and http.path == "/x"\n', "proxy to"),
    ('drop if pkt.dst_port == 443 and http.method == "GET"\n', "proxy to"),
    ('drop if pkt.dst_port == 443 and quic.version == "1"\n', "phase 2"),
    ('drop if pkt.dst_port == 443 and tls.cipher == "x"\n',
     "unknown field 'tls.cipher'"),
    ('drop if pkt.dst_port == 443 and tls.sni ends_with "x.example"\n',
     "leading dot"),
    ('drop if pkt.dst_port == 443 and tls.sni == "not a name"\n',
     "not a name"),
    ('drop if pkt.dst_port == 443 and tls.sni < "a"\n', "compares with"),
    ('drop if pkt.dst_port == 443 and tls.alpn == "h2"\n', "contains"),
    ('drop if pkt.dst_port == 443 and tls.ech == maybe\n', "present"),
    ('drop if pkt.dst_port == 443 and tls.present == "x"\n', "a bool"),
    ('drop if pkt.dst_port == 443 and tls.sni\n', "not a bool"),
    ("allow if conntrack(pkt).state in [established] and not l7\ndrop\n",
     "holds none"),
  ])
  def test_refusals(self, body, want):
    assert want in _refused(body)

  def test_a_table_of_another_kind(self):
    tables = 'table t { kind = cidr4 max = 4 source = "/t" }\n'
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni in t\n',
                   tables=tables)
    assert "kind = fqdn" in msg

  def test_an_unknown_table(self):
    assert "unknown table" in _refused(
      'drop if pkt.dst_port == 443 and tls.sni in nowhere\n')

  def test_a_learned_table_after_the_first_l7_rule(self):
    tables = "table seen { kind = ipv4 max = 4 ttl = 60 }\n"
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
                   "drop if pkt.src_ip in seen\n", tables=tables)
    assert "cannot evaluate" in msg

  def test_bypass_with_two_ways_says_which(self):
    zones = ("zone lan = [lan0] { l7_unavailable = bypass }\n"
             "zone wan = [wan0]\nzone dmz = [dmz0]\n")
    msg = _refused('redirect to dmz if pkt.dst_port == 443 and tls.sni == '
                   '"a.internal"\nredirect to wan\n', zones=zones)
    assert "redirect to dmz, redirect to wan" in msg

  def test_tc_egress(self):
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        "endpoints pods\n@tc_egress(pods)\n"
        'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    assert "@tc_egress" in exc.value.error.message

  def test_tc_ingress_of_an_endpoints_zone_holds(self):
    # Milestone 5: the park at the pods' @tc_ingress, and the zone
    # given its @tc_egress for the server-facing check.
    p = analyzer.analyze(parser.parse(
      "endpoints pods\n@tc_ingress(pods)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    blocks = {zp.hook.kind: zp for zp in p.programs}
    assert blocks["tc_ingress"].l7_park is not None
    assert blocks["tc_egress"].implied
    assert blocks["tc_egress"].l7_park is None

  @pytest.mark.parametrize("attrs,want", [
    ("{ tunnel = nodes source_check = off }", "tunnel"),
    ("{ handoff = up }", "handoff"),
    ("{ masquerade = cluster }", "masquerades"),
  ])
  def test_tc_ingress_of_a_zone_it_cannot_serve(self, attrs, want):
    tables = (
      "table nodes { kind = cidr4 max = 4 value = ipv4 "
      'source = "/n" writable = true }\n'
      'table cluster { kind = cidr4 max = 4 source = "/c" '
      "writable = true }\n")
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        f"{tables}endpoints up {{ masquerade = cluster }}\n"
        f"endpoints pods {attrs}\n"
        "@tc_ingress(pods)\n"
        'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    msg = exc.value.error.message
    assert "@tc_ingress(pods)" in msg and want in msg

  def test_snat_remote_is_refused(self):
    tables = (
      'table s { kind = service max = 4 backends = b source = "/s" '
      "writable = true }\n"
      'table b { kind = backend max = 4 source = "/b" writable = true }\n')
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        f"{tables}endpoints pods {{ services = s snat_remote = on }}\n"
        "@tc_ingress(pods)\n"
        'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    assert "snat_remote" in exc.value.error.message

  def test_endpoints_l7_unavailable(self):
    p = analyzer.analyze(parser.parse(
      "endpoints pods { l7_unavailable = bypass l7_names = all }\n"
      "@tc_ingress(pods)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
      "allow\n"))
    park = next(zp.l7_park for zp in p.programs if zp.l7_park)
    assert park.fail_open and park.bypass == 1

  def test_endpoints_l7_unavailable_value(self):
    with pytest.raises(FwlException) as exc:
      parser.parse("endpoints pods { l7_unavailable = open }\n"
                   "@tc_ingress(pods)\nallow\n")
    assert "endpoints 'pods': l7_unavailable is closed" in (
      exc.value.error.message)

  def test_endpoints_l7_attribute_without_rules_warns(self):
    p = analyzer.analyze(parser.parse(
      "endpoints pods { l7_names = all }\n@tc_ingress(pods)\nallow\n"))
    assert any("endpoints 'pods' sets l7_unavailable or l7_names" in
               w.message for w in p.warnings)

  def test_a_def_body(self):
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        '@xdp(x)\ndef f(pkt):\n  if tls.sni == "a.example":\n    drop\n'
        "  allow\n"))
    assert "def" in exc.value.error.message

  def test_a_shared_helper(self):
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        'def h(pkt):\n  if tls.present:\n    drop\n'
        "@xdp(x)\ndef f(pkt):\n  h(pkt)\n  allow\n"))
    assert "helper" in exc.value.error.message

  def test_a_chain(self):
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
                   "chain two\nallow\n")
    assert "split pipeline" in msg

  def test_too_many_rules(self):
    body = 'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n' + (
      "drop if pkt.proto == tcp and pkt.dst_port == 9\n" * 253)
    assert "at most 253" in _refused(body)
