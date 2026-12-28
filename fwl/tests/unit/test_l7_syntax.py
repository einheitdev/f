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
    ('drop if pkt.proto == udp and pkt.dst_port == 80 and http.host == '
     '"a.example"\n', "HTTP/1 on TCP"),
    ('drop if pkt.proto == icmp and pkt.dst_port == 443 and tls.present\n',
     "an L7 rule holds TCP, or UDP for QUIC"),
    ('drop if pkt.dst_port == 443 and pkt.tcp.syn and tls.sni == '
     '"a.example"\n', "per-packet and per-flow do not mix: pkt.tcp.syn"),
    ('drop if pkt.dst_port == 443 and conntrack(pkt).state == new and '
     'tls.sni == "a.example"\n', "conntrack(pkt).state"),
    ('drop if pkt.dst_port == 443 and tls.sni == "a.example" limited by '
     'rate_limit(5, per=src_ip)\n', "rate limit"),
    ('drop if pkt.dst_port == 443 and (tls.sni == "a.example" or '
     'pkt.src_port == 5)\n', "in one `or` or `not`"),
    ('log if pkt.dst_port == 443 and tls.sni == "a.example"\n',
     "allow, drop, reject, redirect or proxy"),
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
     "drop if pkt.src_ip in geoip(RU)\n"
     'drop if pkt.dst_port == 443 and tls.sni == "b.example"\n',
     "cannot evaluate"),
    ('drop if pkt.dst_port == 443 and http.path == "/x"\n', "proxy to"),
    ('drop if pkt.dst_port == 443 and http.method == "GET"\n', "proxy to"),
    ('drop if pkt.dst_port == 443 and quic.version == "1"\n',
     "`v1`, `v2` or `other`"),
    ('drop if pkt.dst_port == 443 and quic.dcid == "1"\n',
     "f-l7 reads `quic.version` and the ClientHello"),
    ('drop if pkt.proto == tcp and pkt.dst_port == 443 and '
     'quic.version == other\n', "QUIC's, which runs on UDP"),
    ('drop if pkt.dst_port == 443 and quic.version == v1 and '
     'http.host == "a"\n', "no flow has both"),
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

  def test_a_learned_table_between_the_l7_rules(self):
    tables = "table seen { kind = ipv4 max = 4 ttl = 60 }\n"
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
                   "drop if pkt.src_ip in seen\n"
                   'drop if pkt.dst_port == 443 and tls.sni == "b.example"\n',
                   tables=tables)
    assert "cannot evaluate" in msg
    assert "or below the last (line 8)" in msg

  def test_per_packet_after_the_last_l7_rule(self):
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
                   "allow if conntrack(pkt).state == new\n")
    assert "per-packet and per-flow do not mix" in msg
    assert "after the last L7 rule" in msg

  def test_bypass_with_a_datapath_tail(self):
    zones = "zone lan = [lan0] { l7_unavailable = bypass }\n"
    tables = "table seen { kind = ipv4 max = 4 ttl = 60 }\n"
    msg = _refused('drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'
                   "allow if pkt.src_ip in seen\n", zones=zones,
                   tables=tables)
    assert "l7_unavailable = bypass" in msg and "datapath alone" in msg

  def test_bypass_with_two_ways_says_which(self):
    zones = ("zone lan = [lan0] { l7_unavailable = bypass }\n"
             "zone wan = [wan0]\nzone dmz = [dmz0]\n")
    msg = _refused('redirect to dmz if pkt.dst_port == 443 and tls.sni == '
                   '"a.internal"\nredirect to wan\n', zones=zones)
    assert "redirect to dmz, redirect to wan" in msg

  def test_tc_egress_beside_a_park_at_tc_ingress(self):
    with pytest.raises(FwlException) as exc:
      analyzer.analyze(parser.parse(
        "endpoints pods\n@tc_ingress(pods)\n"
        'drop if pkt.dst_port == 443 and tls.sni == "b.example"\nallow\n'
        "@tc_egress(pods)\n"
        'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    assert "holds flows at its @tc_ingress too" in exc.value.error.message

  def test_tc_egress_of_a_tunnel_holds_the_boxs_own(self):
    # The box's own connections to other nodes' pods leave by the
    # tunnel's device: held there before the key is set.
    p = analyzer.analyze(parser.parse(
      "endpoints t { tunnel = nodes }\n"
      "table nodes { kind = cidr4 max = 4 value = ipv4 source = \"/n\" }\n"
      "@tc_egress(t)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    hooks = {z.hook.kind: z for z in p.programs}
    assert hooks["tc_egress"].l7_park is not None
    assert hooks["tc_ingress"].l7_park is None

  def test_tc_egress_of_a_handoff_zone_holds_the_boxs_own(self):
    # A handoff zone with a block of its own is an L3 device's
    # (FWL_V04_SPEC.md § L3 devices), whose @tc_egress holds the box's
    # own connections; its @tc_ingress hands off and checks the replies.
    p = analyzer.analyze(parser.parse(
      "endpoints up { masquerade = cluster }\n"
      "table cluster { kind = cidr4 max = 4 source = \"/c\" }\n"
      "endpoints wg { handoff = up }\n@tc_egress(wg)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    hooks = {z.hook.kind: z for z in p.programs if z.zone_name == "wg"}
    assert hooks["tc_egress"].l7_park is not None
    assert hooks["tc_ingress"].implied

  def test_tc_egress_holds_the_boxs_own(self):
    # The park for the box's own sockets, the zone given its @tc_ingress
    # for the server-facing check.
    p = analyzer.analyze(parser.parse(
      "endpoints uplink { source_check = off }\n@tc_egress(uplink)\n"
      'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'))
    hooks = {z.hook.kind: z for z in p.programs}
    assert hooks["tc_egress"].l7_park is not None
    assert hooks["tc_ingress"].l7_park is None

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
    ("{ handoff = up }", "an L3 device's"),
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


_NAME_RULE = 'drop if pkt.dst_port == 443 and tls.sni == "a.example"\n'


class TestEstablishedShortcut:
  """Rule 9: an established shortcut above the L7 rules that would
  forward a held flow's packets past f-l7's decision is refused."""

  @pytest.mark.parametrize("shortcut", [
    "allow if conntrack(pkt).state in [established, related]",
    "allow if conntrack(pkt).state == established",
    "allow if conntrack(pkt).state != new",
    "redirect to wan if conntrack(pkt).state in [established]",
    "allow if conntrack(pkt).state == established and pkt.proto == tcp",
    "allow if conntrack(pkt).state == established and "
    "pkt.proto == tcp and pkt.dst_port in [80, 443]",
    "allow if conntrack(pkt).state == established and "
    "pkt.src_ip == 10.0.0.1",
    "allow if conntrack(pkt).state == established or l7",
    "allow if conntrack(pkt).state == established or "
    "(pkt.proto == tcp and pkt.dst_port == 22)",
    # The park passes the handshake and holds the first data, which is
    # established: forwarding the SYN too does not keep the flow out.
    "allow if conntrack(pkt).state in [new, established]",
  ])
  def test_refused(self, shortcut):
    msg = _refused(f"{shortcut}\n{_NAME_RULE}allow\n")
    # ZONES and the block's header are lines 1 to 4.
    assert "the rule on line 5 forwards established connections" in msg
    assert "first L7 rule (line 6)" in msg
    assert "Add `and not l7` to line 5" in msg

  def test_the_error_points_at_the_shortcut(self):
    with pytest.raises(FwlException) as exc:
      _compile("allow if conntrack(pkt).state == established\n"
               f"{_NAME_RULE}allow\n")
    assert exc.value.error.span.line == 5

  def test_held_by_a_port_table(self):
    tables = 'table web { kind = port max = 4 source = "/p" }\n'
    body = ("allow if conntrack(pkt).state == established and "
            "pkt.proto == tcp and pkt.dst_port == 22\n"
            "drop if pkt.dst_port in web and tls.sni == \"a.example\"\n"
            "allow\n")
    assert "Add `and not l7`" in _refused(body, tables=tables)

  @pytest.mark.parametrize("port,refused", [(22, False), (8000, True),
                                            (8080, True), (8081, False)])
  def test_held_by_a_range(self, port, refused):
    body = ("allow if conntrack(pkt).state == established and "
            f"pkt.proto == tcp and pkt.dst_port == {port}\n"
            "drop if pkt.dst_port in 8000..8080 and http.host == "
            "\"a.example\"\nallow\n")
    if refused:
      assert "Add `and not l7`" in _refused(body)
    else:
      _compile(body)

  @pytest.mark.parametrize("shortcut", [
    "allow if conntrack(pkt).state in [established, related] and not l7",
    "allow if not l7 and conntrack(pkt).state == established",
    "redirect to wan if conntrack(pkt).state in [established] and not l7",
    # Disjoint from what the block holds (TCP and UDP to 443).
    "allow if conntrack(pkt).state == established and pkt.proto == icmp",
    "allow if conntrack(pkt).state == established and pkt.proto == tcp "
    "and pkt.dst_port == 22",
    "allow if conntrack(pkt).state == established and "
    "pkt.proto == tcp and pkt.dst_port in [22, 25]",
    # Not established.
    "allow if conntrack(pkt).state == related",
    "allow if conntrack(pkt).state == new and pkt.proto == tcp and "
    "pkt.dst_port == 22",
    # Does not forward.
    "drop if conntrack(pkt).state == invalid",
    "drop if conntrack(pkt).state == established and pkt.proto == tcp "
    "and pkt.dst_port == 23",
  ])
  def test_accepted(self, shortcut):
    _compile(f"{shortcut}\n{_NAME_RULE}allow\n")

  def test_below_the_first_l7_rule_is_not_a_shortcut(self):
    # Rule 5 decides it: ct state is refused after the first L7 rule.
    msg = _refused(f"{_NAME_RULE}allow if conntrack(pkt).state == "
                   "established\nallow\n")
    assert "Add `and not l7`" not in msg

  def test_a_block_without_l7_rules_keeps_its_shortcut(self):
    _compile("allow if conntrack(pkt).state in [established, related]\n"
             "drop if pkt.proto == tcp and pkt.dst_port == 23\nallow\n")

  def test_another_blocks_shortcut_is_its_own(self):
    _compile(f"{_NAME_RULE}allow\n@xdp(wan)\nredirect to lan if "
             "conntrack(pkt).state in [established, related]\ndrop\n")
