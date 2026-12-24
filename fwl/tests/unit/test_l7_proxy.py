"""`proxy to <upstream>`: the language, the analyzer, the ruleset, the
bundle and the park's terminate path (LAYER7_REDESIGN.md § 12, § 6
rule 9, decision 9).

The corpus group `65_l7_proxy` runs the datapath through the three
oracles; this holds the rest: each refusal and its words, `l7.json`'s
new parts against the schema, `fwl compile`'s report, the manifest and
the sk_lookup object, the model's transitions, and planted defects
that must turn the corpus red (an oracle that agrees with a park that
terminates nothing is no oracle).
"""
import json
from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, emitter, l7_abi, l7_lookup, l7_model
from fwl import l7_rules, l7park, l7ruleset, parser, pkt, runner
from fwl.errors import FwlException

_REPO = Path(__file__).resolve().parents[3]
_SCHEMA_PATH = _REPO / "docs" / "reference" / "l7-ruleset.schema.json"
_CORPUS = Path(__file__).resolve().parents[1] / "corpus" / "65_l7_proxy"

UPSTREAMS = """\
upstream squid {
  address = 10.0.2.5
  port = 3128;
  mode = proxy_v2
}
upstream envoy { address = 2001:db8:2::5 port = 10000 }
"""

GATEWAY = UPSTREAMS + """\
zone lan = [lan0]
zone wan = [wan0]
@xdp(lan)
drop if pkt.src_ip == 10.0.0.66
drop if pkt.dst_port == 80 and http.host == "blocked.test"
proxy to squid if pkt.dst_port == 80
proxy to envoy if pkt.dst_port == 8443 and tls.sni ends_with ".internal"
drop if pkt.dst_port == 443 and tls.sni == "blocked.test"
redirect to wan
@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""


def _analyze(text: str) -> ast.Program:
  return analyzer.analyze(parser.parse(text))


def _refused(text: str) -> str:
  with pytest.raises(FwlException) as e:
    _analyze(text)
  return e.value.error.message


def _block(rules: str, decls: str = UPSTREAMS) -> str:
  return decls + "@xdp(eth0)\n" + rules + "allow\n"


class TestTheLanguage:
  def test_an_upstream_reads(self):
    p = parser.parse(GATEWAY)
    squid, envoy = p.upstreams
    assert (squid.name, squid.address, squid.family, squid.port,
            squid.mode) == ("squid", "10.0.2.5", 4, 3128, "proxy_v2")
    assert (envoy.address, envoy.family, envoy.mode) == (
      "2001:db8:2::5", 6, ast.UPSTREAM_PROXY_V2)

  def test_a_proxy_rule_names_its_upstream(self):
    rule = parser.parse(GATEWAY).programs[0].rules[2]
    assert rule.action == ast.Action.PROXY
    assert rule.upstream == "squid"
    assert l7_rules.is_l7_rule(rule) and l7_rules.is_proxy_rule(rule)

  @pytest.mark.parametrize("decl, words", [
    ("upstream u { address = 10.0.0.1 }", "missing required attribute "
     "'port'"),
    ("upstream u { port = 3128 }", "missing required attribute 'address'"),
    ("upstream u { address = 10.0.0.1 port = 1 port = 2 }",
     "repeats attribute 'port'"),
    ("upstream u { address = 10.0.0.1 port = 1 weight = 2 }",
     "unknown attribute 'weight'"),
    ("upstream u { address = proxy_host port = 1 }",
     "an IPv4 or IPv6 address"),
    ("upstream u { address = 10.0.0.1 port = 70000 }",
     "a number from 1 to 65535"),
    ("upstream u { address = 10.0.0.1 port = 1 mode = splice }",
     "proxy_v2 or transparent"),
  ])
  def test_an_upstream_is_checked_as_it_is_read(self, decl, words):
    with pytest.raises(FwlException) as e:
      parser.parse(decl + "\n@xdp(eth0)\nallow\n")
    assert words in e.value.error.message

  def test_default_proxy_is_a_syntax_error(self):
    with pytest.raises(FwlException) as e:
      parser.parse(UPSTREAMS + "@xdp(eth0)\ndefault proxy to squid\n")
    assert e.value.error.category == "syntax"

  def test_proxy_v2_and_upstreams_stay_identifiers(self):
    # `proxy` and `upstream` are reserved; a name that starts with them
    # is not.
    p = parser.parse("zone proxy_v2 = [eth0]\nzone upstreams = [eth1]\n"
                     "@xdp(proxy_v2)\nallow\n@xdp(upstreams)\nallow\n")
    assert [z.name for z in p.zones] == ["proxy_v2", "upstreams"]


class TestTheAnalyzer:
  @pytest.mark.parametrize("rules, words", [
    ("proxy to nobody if pkt.dst_port == 80\n",
     "no upstream of that name"),
    ("proxy to squid if pkt.proto == udp and pkt.dst_port == 443\n",
     "hands on a TCP connection, not udp"),
    ("proxy to squid if pkt.dst_port == 443 and quic.version == v1\n",
     "QUIC's"),
    ("proxy to squid if pkt.proto == tcp\n", "names its ports"),
    ("proxy to squid if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
     "drop if pkt.dst_port == 443 and tls.sni == \"b.example\"\n",
     "Say which is meant"),
  ])
  def test_refusals(self, rules, words):
    assert words in _refused(_block(rules))

  def test_transparent_mode_is_built_for_a_rule_of_its_family(self):
    prog = _analyze(
      "upstream sq { address = 10.0.2.5 port = 3129 mode = transparent }\n"
      "upstream sq6 { address = fd00:c::5 port = 3129 "
      "mode = transparent }\n@xdp(eth0)\n"
      "proxy to sq if pkt.dst_port == 80 and pkt.src_ip in [10.0.0.0/24]\n"
      "proxy to sq6 if pkt.dst_port == 80 and pkt.src_ip6 in "
      "[fd00:a::/64]\nallow\n")
    assert prog.programs[0].l7_park.terminate is not None
    assert [u.mode for u in prog.upstreams] == ["transparent"] * 2

  def test_transparent_mode_by_the_destination_family_too(self):
    _analyze(
      "upstream sq { address = 10.0.2.5 port = 3129 mode = transparent }\n"
      "@xdp(eth0)\nproxy to sq if pkt.dst_ip == 203.0.113.2 and "
      "pkt.dst_port == 80\nallow\n")

  @pytest.mark.parametrize("rule,words", [
    # Either family could match: the other's connections cannot be
    # connected from their client's address to this proxy.
    ("proxy to sq if pkt.dst_port == 80\n",
     "can take only IPv4 connections"),
    # A negative read does not select a family.
    ("proxy to sq if pkt.dst_port == 80 and not pkt.src_ip in "
     "[10.0.0.66/32]\n", "and pkt.src_ip in [<your clients>]"),
    # The other family's field selects the other family.
    ("proxy to sq if pkt.dst_port == 80 and pkt.src_ip6 in "
     "[fd00:a::/64]\n", "can take only IPv4 connections"),
  ])
  def test_transparent_mode_refuses_a_rule_of_either_family(self, rule,
                                                            words):
    words_got = _refused(
      "upstream sq { address = 10.0.2.5 port = 3129 mode = transparent }\n"
      "@xdp(eth0)\n" + rule + "allow\n")
    assert words in words_got and "transparent" in words_got

  @pytest.mark.parametrize("address,words", [
    ("127.0.0.1", "a loopback address"),
    ("::1", "a loopback address"),
    ("0.0.0.0", "not the address of one host"),
    ("224.0.0.5", "not the address of one host"),
    ("255.255.255.255", "not the address of one host"),
    ("fe80::5", "IPv6 link-local"),
    ("::ffff:10.0.2.5", "IPv4-mapped"),
  ])
  def test_transparent_mode_refuses_an_address_no_reply_comes_from(
      self, address, words):
    field = "pkt.src_ip6" if ":" in address else "pkt.src_ip"
    net = "::/0" if ":" in address else "0.0.0.0/0"
    got = _refused(
      f"upstream sq {{ address = {address} port = 3129 "
      f"mode = transparent }}\n@xdp(eth0)\n"
      f"proxy to sq if pkt.dst_port == 80 and {field} in [{net}]\n"
      f"allow\n")
    assert words in got and "mode = transparent" in got

  def test_transparent_mode_is_refused_at_an_endpoints_zone(self):
    # In a cluster the proxy's replies to a pod's address go to the pod.
    got = _refused(
      "upstream sq { address = 10.96.0.50 port = 3128 "
      "mode = transparent }\nendpoints pods\n@tc_ingress(pods)\n"
      "proxy to sq if pkt.dst_port == 80 and pkt.src_ip in "
      "[10.244.0.0/16]\nallow\n")
    assert "endpoints zone does not build" in got
    assert "routed to the pod" in got and "proxy_v2" in got

  def test_one_proxy_port_in_two_modes_is_refused(self):
    got = _refused(
      "upstream a { address = 10.0.2.5 port = 3129 }\n"
      "upstream b { address = 10.0.2.5 port = 3129 mode = transparent }\n"
      "@xdp(eth0)\nproxy to a if pkt.dst_port == 80\n"
      "proxy to b if pkt.dst_port == 81 and pkt.src_ip in [0.0.0.0/0]\n"
      "allow\n")
    assert "the same proxy in mode = proxy_v2" in got

  def test_proxy_v2_takes_either_family(self):
    # The header carries the client of either family: no selection.
    _analyze("upstream sq { address = 10.0.2.5 port = 3128 }\n"
             "@xdp(eth0)\nproxy to sq if pkt.dst_port == 80\nallow\n")

  def test_a_source_rewrite_above_it_terminates_before_it(self):
    prog = _analyze(UPSTREAMS + "zone lan = [lan0]\nzone wan = [wan0]\n"
                    "@xdp(lan)\ndrop if pkt.src_ip == 10.0.0.66\n"
                    "masquerade\nsnat to 198.51.100.1 if "
                    "pkt.src_ip in [10.0.1.0/24]\n"
                    "proxy to squid if pkt.dst_port == 80\n"
                    "redirect to wan\n")
    park = prog.programs[0].l7_park
    assert park.terminate is not None
    # The first rewrite's index: the terminate step runs there.
    assert park.prewrite == 1
    assert park.position == 3

  def test_without_a_rewrite_it_terminates_in_the_park(self):
    park = _analyze(GATEWAY).programs[0].l7_park
    assert park.terminate is not None and park.prewrite is None

  def test_a_port_forward_above_it_is_refused(self):
    words = _refused(UPSTREAMS + "zone wan = [wan0]\nzone dmz = [dmz0]\n"
                     "@xdp(wan)\ndnat to 10.0.2.9:80 if pkt.proto == tcp "
                     "and pkt.dst_port == 80\n"
                     "proxy to squid if pkt.dst_port == 80\n"
                     "redirect to dmz\n")
    assert "forwards a port above it" in words
    assert "dnat to <proxy address>" in words

  @pytest.mark.parametrize("between", [
    "allow if pkt.dst_ip == 192.0.2.1", "redirect to wan if pkt.proto == "
    "tcp and pkt.dst_port == 22"])
  def test_a_forward_between_the_rewrite_and_it_is_refused(self, between):
    words = _refused(UPSTREAMS + "zone lan = [lan0]\nzone wan = [wan0]\n"
                     f"@xdp(lan)\nmasquerade\n{between}\n"
                     "proxy to squid if pkt.dst_port == 80\n"
                     "redirect to wan\n")
    assert "forwards between the two" in words
    assert "Move the rule above line" in words

  def test_a_drop_between_the_rewrite_and_it_stands(self):
    park = _analyze(UPSTREAMS + "zone lan = [lan0]\nzone wan = [wan0]\n"
                    "@xdp(lan)\nmasquerade\ndrop if pkt.proto == tcp and "
                    "pkt.dst_port == 22\n"
                    "proxy to squid if pkt.dst_port == 80\n"
                    "redirect to wan\n").programs[0].l7_park
    assert park.prewrite == 0

  def test_the_emitted_step_and_notes(self):
    src = emitter.emit(_analyze(
      UPSTREAMS + "zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n"
      "masquerade if pkt.src_ip in [10.0.0.0/24]\n"
      "snat to 198.51.100.1 if pkt.src_ip in [10.0.1.0/24]\n"
      "proxy to squid if pkt.dst_port == 80\nredirect to wan\n"))
    body = src[src.index("int fwl_prog"):]
    # The step before the first rewrite, the notes in place of each
    # rewrite, the park's own terminate step off, the segment up first.
    assert body.index("fwl_l7_term_wire(ctx") < body.index(
      "fwl_masquerade(ctx)")
    assert "fwl_l7_ts = fwl_l7_masq_src();" in body
    assert "fwl_l7_ts = bpf_htonl(" in body
    assert "return fwl_l7_term_up(ctx, fwl_l7_ts);" in body
    assert body.index("fwl_l7_term_up(ctx") < body.index("fwl_l7_park(ctx")
    assert ", 0, &fwl_l7r)" in body

  def test_an_endpoints_zone_terminates_by_ports_and_clients(self):
    # At a Kubernetes node's pods the terminate predicate reads the
    # rule's clients too, from a table the datapath reads.
    park = _analyze(
      UPSTREAMS + "table p { kind = cidr4 max = 8 source = \"/p\" }\n"
      "endpoints pods\n@tc_ingress(pods)\n"
      "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
      "proxy to squid if pkt.src_ip in p and pkt.dst_port == 443\n"
      "allow\n").programs[0].l7_park
    assert park.terminate is not None and park.prewrite is None
    fields = [c.field.name for c in park.terminate.operands]
    assert fields == ["pkt.proto", "pkt.src_ip", "pkt.dst_port"]

  def test_an_endpoints_zone_without_clients_takes_the_port(self):
    park = _analyze(UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
                    "proxy to squid if pkt.dst_port == 80\nallow\n"
                    ).programs[0].l7_park
    assert [c.field.name for c in park.terminate.operands] == [
      "pkt.proto", "pkt.dst_port"]

  def test_an_endpoints_zone_terminates_a_rule_by_name_by_its_packet_part(
      self):
    # The rest of the port goes on from the node's address (fwd's
    # broker); the name is f-l7's to read on the terminated connection.
    park = _analyze(UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
                    "proxy to squid if pkt.dst_port == 443 and tls.sni "
                    "ends_with \".example.com\"\nallow\n"
                    ).programs[0].l7_park
    assert [c.field.name for c in park.terminate.operands] == [
      "pkt.proto", "pkt.dst_port"]

  def test_an_endpoints_zone_terminates_only_the_destinations_named(self):
    park = _analyze(UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
                    "proxy to squid if pkt.dst_ip in [192.0.2.0/24] and "
                    "pkt.dst_port == 443\nallow\n").programs[0].l7_park
    assert [c.field.name for c in park.terminate.operands] == [
      "pkt.proto", "pkt.dst_ip", "pkt.dst_port"]

  def test_an_endpoints_zone_leaves_a_table_f_l7_alone_reads_to_it(self):
    # A destination in an `l7_only` table: the datapath cannot read it,
    # so it terminates the port and f-l7 reads the table.
    park = _analyze(UPSTREAMS + "table d { kind = cidr4 max = 8 source = "
                    "\"/d\" l7_only = true }\n"
                    "endpoints pods\n@tc_ingress(pods)\n"
                    "proxy to squid if pkt.dst_ip in d and "
                    "pkt.dst_port == 443\nallow\n").programs[0].l7_park
    assert [c.field.name for c in park.terminate.operands] == [
      "pkt.proto", "pkt.dst_port"]

  @pytest.mark.parametrize("rules", [
    "allow if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
    "proxy to squid if pkt.dst_port == 443\n",
    "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
    "allow if pkt.dst_ip == 192.0.2.1\n"
    "proxy to squid if pkt.dst_port == 443\n",
  ])
  def test_an_endpoints_zone_may_allow_before_the_proxy(self, rules):
    # What f-l7 allows of a terminated connection is connected onward
    # from the node's address.
    park = _analyze(UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
                    + rules + "allow\n").programs[0].l7_park
    assert park.terminate is not None

  def test_a_terminated_syn_keeps_the_tail_pick(self):
    files = emitter.emit_bundle(_analyze(
      UPSTREAMS + "table ipc { kind = cidr4 value = ident max = 8 source "
      "= \"/i\" }\nendpoints pods\n@tc_ingress(pods)\n"
      "proxy to squid if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
      "allow if ident(pkt.dst_ip, ipc) == 7\ndrop\n"))
    src = files["pods.tc_ingress.bpf.c"]
    assert "v->l7_copies = (__u8)tail;" in src
    assert "fwl_l7_park(ctx, " in src and ", fwl_l7t, " in src

  def test_an_endpoints_zone_selects_clients_by_a_datapath_table(self):
    words = _refused(
      UPSTREAMS + "table p { kind = cidr4 max = 8 source = \"/p\" "
      "l7_only = true }\nendpoints pods\n@tc_ingress(pods)\n"
      "proxy to squid if pkt.src_ip in p and pkt.dst_port == 443\n"
      "allow\n")
    assert "l7_only" in words and "datapath" in words

  def test_an_endpoints_zone_park_marks_a_terminated_segment(self):
    files = emitter.emit_bundle(_analyze(
      UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
      "proxy to squid if pkt.dst_port == 80\nallow\n"))
    src = files["pods.tc_ingress.bpf.c"]
    assert "ctx->mark |= (__u32)*mark;" in src
    assert "FWL_L7_CFG_TERMINATE_MARK" in src
    assert l7_lookup.SOURCE in files
    m = l7park.manifest(_analyze(
      UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
      "proxy to squid if pkt.dst_port == 80\nallow\n"))
    assert m["terminate"]["zones"] == {"pods": [80]}
    # No companion: the park at tc marks the segment itself.
    assert m["companions"] == {}

  def test_a_declared_upstream_twice(self):
    words = _refused("upstream a { address = 10.0.0.1 port = 1 }\n"
                     "upstream a { address = 10.0.0.2 port = 2 }\n"
                     "@xdp(eth0)\nproxy to a if pkt.dst_port == 80\nallow\n")
    assert "declared twice" in words

  def test_an_unused_upstream_is_a_warning(self):
    p = _analyze(UPSTREAMS + "@xdp(eth0)\n"
                 "proxy to squid if pkt.dst_port == 80\nallow\n")
    assert any("upstream 'envoy'" in w.message for w in p.warnings)

  def test_the_terminate_predicate_is_tcp_to_the_proxied_ports(self):
    park = _analyze(GATEWAY).programs[0].l7_park
    assert park.terminate is not None
    alts = park.terminate.operands
    assert all(isinstance(a, ast.AndOp) for a in alts)
    ports = [a.operands[1].operand.value for a in alts]
    assert ports == [80, 8443]
    assert all(a.operands[0].operand.proto == ast.Proto.TCP for a in alts)

  def test_a_block_without_proxy_terminates_nothing(self):
    p = _analyze("@xdp(eth0)\ndrop if pkt.dst_port == 443 and "
                 "tls.sni == \"a.example\"\nallow\n")
    assert p.programs[0].l7_park.terminate is None


def _jsonschema():
  return pytest.importorskip("jsonschema")


def _schema() -> dict:
  """The ruleset's schema; the core's source tarball has no docs/."""
  if not _SCHEMA_PATH.exists():
    pytest.skip("no docs/reference/l7-ruleset.schema.json here")
  return json.loads(_SCHEMA_PATH.read_text())


class TestTheRuleset:
  def _rs(self, text=GATEWAY):
    return l7ruleset.ruleset(_analyze(text), text)

  def test_validates(self):
    _jsonschema().validate(self._rs(), _schema())

  def test_says_what_the_policy_says(self):
    rs = self._rs()
    assert rs["upstreams"] == {
      "squid": {"address": "10.0.2.5", "family": 4, "port": 3128,
                "mode": "proxy_v2"},
      "envoy": {"address": "2001:db8:2::5", "family": 6, "port": 10000,
                "mode": "proxy_v2"}}
    zone = rs["zones"]["lan"]
    proxies = [r for r in zone["rules"] if r["action"] == "proxy"]
    assert [(r["upstream"], r["verdict"]) for r in proxies] == [
      ("squid", "proxy"), ("envoy", "proxy")]
    assert [(t["rule"], t["ports"]) for t in zone["terminate"]] == [
      (2, [[80, 80]]), (3, [[8443, 8443]])]

  def test_a_proxy_without_its_upstream_is_refused_by_the_schema(self):
    rs = self._rs()
    rule = next(r for r in rs["zones"]["lan"]["rules"]
                if r["action"] == "proxy")
    del rule["upstream"]
    js = _jsonschema()
    with pytest.raises(js.ValidationError):
      js.validate(rs, _schema())

  def test_no_proxy_no_upstreams_no_terminate(self):
    text = ("@xdp(eth0)\ndrop if pkt.dst_port == 443 and "
            "tls.sni == \"a.example\"\nallow\n")
    rs = self._rs(text)
    assert "upstreams" not in rs
    assert "terminate" not in rs["zones"]["eth0"]

  def test_the_report_names_terminated_and_parked_ports_apart(self):
    lines = l7ruleset.report(_analyze(GATEWAY))
    assert lines[0].startswith(
      "l7: zone 'lan' terminates tcp/80 (rule 2), tcp/8443 (rule 3) in "
      "f-l7 for proxy to squid (proxy_v2 to 10.0.2.5:3128), envoy "
      "(proxy_v2 to [2001:db8:2::5]:10000)")
    assert lines[1].startswith(
      "l7: zone 'lan' holds tcp/443 (rule 4), udp/443 (rule 4) for f-l7")

  def test_a_transparent_upstream_is_in_the_ruleset_and_the_report(self):
    text = ("upstream sq { address = 10.0.2.5 port = 3129 "
            "mode = transparent }\nzone lan = [lan0]\nzone wan = [wan0]\n"
            "@xdp(lan)\nproxy to sq if pkt.dst_port == 80 and pkt.src_ip "
            "in [10.0.0.0/24]\nredirect to wan\n")
    rs = self._rs(text)
    _jsonschema().validate(rs, _schema())
    assert rs["upstreams"] == {"sq": {"address": "10.0.2.5", "family": 4,
                                      "port": 3129, "mode": "transparent"}}
    assert l7ruleset.report(_analyze(text))[0].startswith(
      "l7: zone 'lan' terminates tcp/80 (rule 0) in f-l7 for proxy to sq "
      "(transparent to 10.0.2.5:3129)")


class TestTheBundle:
  def test_the_manifest_and_the_objects(self, tmp_path):
    cli._emit_bundle_dir(_analyze(GATEWAY), tmp_path)
    m = json.loads((tmp_path / "manifest.json").read_text())["l7"]
    assert m["terminate"]["zones"] == {"lan": [80, 8443]}
    look = m["terminate"]["lookup"]
    assert look["source"] == l7_lookup.SOURCE
    assert look["program"] == l7_lookup.PROGRAM
    # The far side of a terminated flow arrives at the WAN port: every
    # @xdp zone has the companion.
    assert set(m["companions"]) == {"lan", "wan"}
    src = (tmp_path / l7_lookup.SOURCE).read_text()
    for name in ("conntrack", "conntrack6", l7_abi.STATS_MAP,
                 *l7_abi.LOCAL_MAPS, l7_lookup.LISTEN_MAP):
      assert f"}} {name} SEC" in src, name
    assert 'SEC("sk_lookup")' in src

  def test_a_bundle_without_proxy_has_none_of_it(self, tmp_path):
    text = ("zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n"
            "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
            "redirect to wan\n@xdp(wan)\ndrop\n")
    files = emitter.emit_bundle(_analyze(text))
    assert l7_lookup.SOURCE not in files
    assert "wan.l7tc.bpf.c" not in files
    m = l7park.manifest(_analyze(text))
    assert "terminate" not in m and set(m["companions"]) == {"lan"}

  def test_the_park_is_told_the_terminate_predicate(self):
    files = emitter.emit_bundle(_analyze(GATEWAY))
    lan = files["lan.bpf.c"]
    call = lan[lan.index("fwl_l7_park(ctx, 0x"):]
    call = call[:call.index("&fwl_l7r)")]
    assert "dst_port == 80" in call or "80" in call
    assert "8443" in call
    # The server-facing check passes a terminated flow's far side up.
    wan = files["wan.bpf.c"]
    assert "fwl_l7q == 2 ? XDP_PASS : XDP_DROP" in wan


def _seg(flags, seq=0, ack=0, paylen=0):
  return l7_model.Segment(flags=flags, seq=seq, ack_seq=ack, paylen=paylen)


class TestTheModel:
  SYN = l7_model.SYN
  ACK = l7_model.ACK
  NOW = 10_000_000_000
  FRESH = NOW - 1000

  def test_a_syn_terminates_and_names_its_zone(self):
    out, e = l7_model.terminate(None, _seg(self.SYN, 999), self.NOW,
                                self.FRESH, False, zone_id=0xABCD)
    assert out.up == l7_abi.META_TERMINATE and out.stat == "terminate"
    assert e.l7_state == l7_abi.L7_TERMINATE and e.l7_base == 0xABCD

  def test_later_segments_go_up_and_are_marked(self):
    _, e = l7_model.terminate(None, _seg(self.SYN), self.NOW, self.FRESH,
                              False)
    out, e2 = l7_model.terminate(e, _seg(self.ACK | l7_model.FIN),
                                 self.NOW, self.FRESH, False)
    assert out.up == l7_abi.META_TERMINATE and out.stat == "terminated"
    assert e2.state & 0x10
    # One conntrack lost goes up too.
    out, none = l7_model.terminate(None, _seg(self.ACK, paylen=3),
                                   self.NOW, self.FRESH, False)
    assert out.up == l7_abi.META_TERMINATE and none is None

  def test_f_l7_gone(self):
    closed, _ = l7_model.terminate(None, _seg(self.SYN), self.NOW, 0, False)
    assert closed.drop and closed.stat == "unavailable_drop"
    assert l7_model.terminate(None, _seg(self.SYN), self.NOW, 0,
                              True) is None

  def test_what_it_leaves_to_the_park(self):
    live = l7_abi.CtValue(last_seen_ns=1, packets=1, state=0x01,
                          l7_state=l7_abi.L7_ALLOW, l7_base=1001)
    # The allowed connection's own SYN again, and its segments.
    assert l7_model.terminate(live, _seg(self.SYN, seq=1000), self.NOW,
                              self.FRESH, False) is None
    assert l7_model.terminate(live, _seg(self.ACK), self.NOW, self.FRESH,
                              False) is None

  def test_another_connections_syn_on_an_allowed_tuple_is_terminated(self):
    live = l7_abi.CtValue(last_seen_ns=1, packets=1, state=0x01,
                          l7_state=l7_abi.L7_ALLOW, l7_base=1001)
    out, e = l7_model.terminate(live, _seg(self.SYN, seq=5000), self.NOW,
                                self.FRESH, False)
    assert out.stat == "terminate" and e.l7_state == l7_abi.L7_TERMINATE

  def test_the_far_side_goes_up(self):
    e = l7_abi.CtValue(last_seen_ns=1, packets=1, state=0x81,
                       l7_state=l7_abi.L7_TERMINATE)
    out, _ = l7_model.reply(e, _seg(self.ACK | self.SYN), self.NOW)
    assert out.up == l7_abi.META_TERMINATE
    assert out.stat == "reply_terminated" and not out.drop


def _case(name: str) -> pkt.PktCase:
  return pkt.load(_CORPUS / name)


def _status(result, oracle):
  return next(o.status for o in result.oracles if o.name == oracle)


class TestVacuity:
  """Each defect planted here must turn a corpus case red."""

  CASE = "seq_a_terminated_flow_goes_up_both_ways.pkt"

  def test_the_case_passes_as_it_is(self):
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "pass"

  def test_a_model_that_never_terminates_fails(self, monkeypatch):
    monkeypatch.setattr(l7_model, "terminate", lambda *a, **k: None)
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "fail"

  def test_a_far_side_that_is_not_passed_up_fails(self, monkeypatch):
    real = l7_model.reply

    def blind(entry, seg, now):
      out, e = real(entry, seg, now)
      if out.up == l7_abi.META_TERMINATE:
        return l7_model.Outcome(False), e
      return out, e
    monkeypatch.setattr(l7_model, "reply", blind)
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "fail"

  def test_a_park_told_nothing_terminates_fails_in_bpf(self, monkeypatch):
    real = l7park.park_call

    def nothing(*a, **k):
      k["terminate"] = None
      return real(*a, **k)
    monkeypatch.setattr(l7park, "park_call", nothing)
    try:
      r = runner.run_case(_case(self.CASE), bpf=True)
    except RuntimeError as e:
      # The bench refuses what the defect makes of the flow: red too.
      assert "XDP" in str(e)
      return
    if _status(r, "bpf") == "skip":
      pytest.skip("the BPF oracle needs root")
    assert _status(r, "bpf") == "fail"


class TestVacuityBelowARewrite:
  """`proxy to` below a masquerade: defects that must turn its case
  red."""

  CASE = "seq_proxy_below_a_masquerade.pkt"

  def test_the_case_passes_as_it_is(self):
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "pass"

  def test_a_step_that_never_takes_the_segment_fails(self, monkeypatch):
    monkeypatch.setattr(l7_model, "terminate_wire", lambda *a, **k: None)
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "fail"

  def test_a_source_not_noted_fails(self, monkeypatch):
    monkeypatch.setattr(l7_abi, "with_onward_source", lambda v, a: v)
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "fail"

  def test_a_rewrite_applied_to_a_terminated_flow_fails_in_bpf(
      self, monkeypatch):
    # The emitter's notes dropped: the masquerade rewrites the terminated
    # SYN, which then makes a NAT anchor and is keyed as rewritten.
    monkeypatch.setattr(l7park, "noted_rewrite",
                        lambda text, cond, source: text)
    r = runner.run_case(_case(self.CASE), bpf=True)
    if _status(r, "bpf") == "skip":
      pytest.skip("the BPF oracle needs root")
    assert _status(r, "bpf") == "fail"


class TestTailPickBelowARewrite:
  """`proxy to` below a masquerade beside the datapath tail: the
  terminate step at the masquerade keeps the tail's pick, as the park's
  does, and defects that drop it must turn the case red."""

  CASE = "seq_proxy_below_a_masquerade_keeps_the_tail_pick.pkt"
  POLICY = UPSTREAMS + """\
zone lan = [lan0]
zone wan = [wan0]
@xdp(lan)
masquerade if pkt.src_ip in [10.0.0.0/24]
proxy to squid if pkt.dst_port == 443 and tls.sni ends_with ".corp.example"
drop if pkt.dst_ip in geoip(RU)
redirect to wan
@xdp(wan)
drop
"""

  @staticmethod
  def _call(src: str) -> str:
    call = src[src.index("fwl_l7_tw = fwl_l7_term_wire("):]
    return call[:call.index(";")]

  def test_the_case_passes_as_it_is(self):
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "pass"

  def test_the_emitted_step_is_given_the_pick(self):
    src = emitter.emit_bundle(_analyze(self.POLICY))["lan.bpf.c"]
    # The tail's drop (entry 2) where the GeoIP range holds, else its
    # redirect (3), as the park computes it.
    assert self._call(src).endswith("? 2u : 3u)")
    assert "v->l7_copies = (__u8)tail;" in src

  def test_without_a_tail_the_step_is_given_none(self):
    src = emitter.emit_bundle(_analyze(self.POLICY.replace(
      "drop if pkt.dst_ip in geoip(RU)\n", "")))["lan.bpf.c"]
    assert self._call(src).endswith(", 0u)")

  def test_the_model_keeps_it(self):
    out, e = l7_model.terminate_wire(
      None, _seg(l7_model.SYN, 999), 10_000_000_000,
      10_000_000_000 - 1000, False, zone_id=1, tail=3)
    assert out.stat == "terminate" and e.l7_copies == 3

  def test_a_model_that_keeps_no_pick_fails(self, monkeypatch):
    real = l7_model.terminate_wire

    def blind(*a, **k):
      k["tail"] = 0
      return real(*a, **k)
    monkeypatch.setattr(l7_model, "terminate_wire", blind)
    assert _status(runner.run_case(_case(self.CASE), bpf=False),
                   "interpreter") == "fail"

  def test_a_step_given_no_pick_fails_in_bpf(self, monkeypatch):
    real = l7park.term_wire_call

    def blind(*a, **k):
      k["tail"] = None
      return real(*a, **k)
    monkeypatch.setattr(l7park, "term_wire_call", blind)
    r = runner.run_case(_case(self.CASE), bpf=True)
    if _status(r, "bpf") == "skip":
      pytest.skip("the BPF oracle needs root")
    assert _status(r, "bpf") == "fail"


class TestOnwardManifest:
  """What fwd's broker reads before it connects an endpoints zone's
  connection onward from the node (`l7park.onward_manifest`)."""

  def test_each_familys_masquerade_tables(self):
    m = l7park.manifest(_analyze(
      UPSTREAMS + "table cl { kind = cidr4 max = 8 source = \"/c\" }\n"
      "table cl6 { kind = cidr6 max = 8 source = \"/c6\" }\n"
      "endpoints pods\nendpoints up { masquerade = cl masquerade6 = cl6 }\n"
      "@tc_ingress(pods)\n"
      "proxy to squid if pkt.dst_port == 443 and tls.sni == \"a.b\"\n"
      "allow\n"))
    assert m["terminate"]["onward"] == {"masquerade": ["cl"],
                                        "masquerade6": ["cl6"],
                                        "zones": ["up"], "zones6": ["up"]}

  def test_none_where_nothing_masquerades(self):
    m = l7park.manifest(_analyze(
      UPSTREAMS + "endpoints pods\n@tc_ingress(pods)\n"
      "proxy to squid if pkt.dst_port == 443\nallow\n"))
    assert m["terminate"]["onward"] == {"masquerade": [], "masquerade6": [],
                                        "zones": [], "zones6": []}

  def test_a_gateway_has_none(self):
    m = l7park.manifest(_analyze(
      UPSTREAMS + "@xdp(eth0)\nproxy to squid if pkt.dst_port == 80\n"
      "allow\n"))
    assert "onward" not in m["terminate"]
