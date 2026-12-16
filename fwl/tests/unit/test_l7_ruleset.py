"""`l7.json`, the ruleset f-l7 is given, held to its schema.

LAYER7_PHASE1.md milestone 2. `docs/reference/l7-ruleset.schema.json`
is the format milestone 3's evaluator reads; every ruleset the compiler
writes here, for the examples below and every policy of the corpus
groups 58_l7 and 59_l7_sequences that compiles, must validate against
it, and say what the policy says. Also: the bundle carries the file and
names it in the manifest, and a bundle that holds no flows has neither;
and `fwl compile`'s per-zone report.
"""
import json
from pathlib import Path

import pytest
import yaml

from fwl import analyzer, drop_abi, l7_abi, l7_rules, l7ruleset, log_abi
from fwl import parser
from fwl import cli
from fwl.errors import FwlException

jsonschema = pytest.importorskip("jsonschema")

_REPO = Path(__file__).resolve().parents[3]
_SCHEMA = json.loads(
  (_REPO / "docs" / "reference" / "l7-ruleset.schema.json").read_text())
_CORPUS = Path(__file__).resolve().parents[1] / "corpus"

GATEWAY = """\
table blocked { kind = fqdn max = 16 source = "/var/lib/f/blocked.txt" }
table web { kind = port max = 4 source = "/var/lib/f/web.txt" }
table lans { kind = cidr4 max = 4 source = "/var/lib/f/lans.txt" }
zone lan = [lan0] { l7_unavailable = bypass l7_names = all }
zone wan = [wan0]
@xdp(lan)
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked   # the list
drop if pkt.dst_port in web and http.host ends_with ".Bad.example"
drop if pkt.dst_port in [8443, 9443] and (not tls.present or \
tls.ech == present)
drop if pkt.src_ip in lans and pkt.dst_port in 8000..8099 and \
tls.alpn contains "h2"
drop if pkt.proto == udp and pkt.dst_port == 443
redirect to wan if pkt.zone == lan
redirect to wan
@xdp(wan)
drop
"""


def _ruleset(text: str) -> dict:
  return l7ruleset.ruleset(analyzer.analyze(parser.parse(text)), text)


def _validate(doc: dict) -> None:
  jsonschema.validate(doc, _SCHEMA)


class TestTheSchema:
  def test_is_a_schema(self):
    jsonschema.Draft202012Validator.check_schema(_SCHEMA)

  def test_the_gateway_validates(self):
    _validate(_ruleset(GATEWAY))

  def test_a_redirect_needs_its_zone(self):
    doc = _ruleset(GATEWAY)
    del doc["zones"]["lan"]["rules"][-2]["to"]
    with pytest.raises(jsonschema.ValidationError):
      _validate(doc)

  def test_another_version_is_refused(self):
    doc = _ruleset(GATEWAY)
    doc["schema"] = "f-l7-ruleset/2"
    with pytest.raises(jsonschema.ValidationError):
      _validate(doc)

  def test_an_unknown_field_is_refused(self):
    doc = _ruleset(GATEWAY)
    doc["zones"]["lan"]["rules"][0]["when"]["all"][2]["field"] = "tls.x"
    with pytest.raises(jsonschema.ValidationError):
      _validate(doc)

  def _corpus_sources(self):
    for p in sorted((_CORPUS / "58_l7").glob("*.pkt")) + sorted(
        (_CORPUS / "59_l7_sequences").glob("*.pkt")):
      yield p.name, yaml.safe_load(p.read_text())["source_fw"]

  def test_every_corpus_policy_validates(self):
    n = 0
    for name, text in self._corpus_sources():
      try:
        doc = _ruleset(text)
      except FwlException:
        continue
      assert doc is not None, name
      _validate(doc)
      n += 1
    assert n >= 12


class TestWhatItSays:
  def setup_method(self):
    self.doc = _ruleset(GATEWAY)
    self.zone = self.doc["zones"]["lan"]

  def test_the_header(self):
    prog = analyzer.analyze(parser.parse(GATEWAY))
    assert self.doc["schema"] == "f-l7-ruleset/1"
    assert self.doc["abi"] == l7_abi.VERSION
    assert self.doc["policy_id"] == drop_abi.policy_id(prog.source_sha256)
    assert self.doc["stamp"] == l7ruleset.stamp(prog)

  def test_the_zone(self):
    z = self.zone
    assert list(self.doc["zones"]) == ["lan"]
    assert z["zone_id"] == log_abi.zone_id("lan")
    assert (z["fail"], z["names"], z["first_rule"]) == ("bypass", "all", 1)
    assert z["bypass"] == 5

  def test_the_tables_f_l7_reads(self):
    assert self.doc["tables"] == {
      "0": {"name": "blocked", "kind": "fqdn",
            "source": "/var/lib/f/blocked.txt", "writable": False},
      "1": {"name": "web", "kind": "port", "source": "/var/lib/f/web.txt",
            "writable": False},
      "2": {"name": "lans", "kind": "cidr4",
            "source": "/var/lib/f/lans.txt", "writable": False},
    }

  def test_the_held_ports(self):
    # A rule on tls.* that names no protocol holds QUIC (UDP) too; the
    # one on http.* (rule 2) holds TCP alone.
    assert self.zone["held"] == [
      {"rule": 1, "proto": "tcp", "ports": [[443, 443]]},
      {"rule": 1, "proto": "udp", "ports": [[443, 443]]},
      {"rule": 2, "proto": "tcp", "ports": [], "port_table": 1},
      {"rule": 3, "proto": "tcp", "ports": [[8443, 8443], [9443, 9443]]},
      {"rule": 3, "proto": "udp", "ports": [[8443, 8443], [9443, 9443]]},
      {"rule": 4, "proto": "tcp", "ports": [[8000, 8099]]},
      {"rule": 4, "proto": "udp", "ports": [[8000, 8099]]},
    ]

  def test_the_rules_and_the_default(self):
    rules = self.zone["rules"]
    assert [r["rule"] for r in rules] == [1, 2, 3, 4, 5, 6, 7, None]
    assert [r["verdict"] for r in rules] == (
      ["deny"] * 5 + ["allow", "allow", "allow"])
    # After the unconditional `redirect to wan`, the default decides no
    # flow: it has no key and no tag.
    assert rules[-1] == {"rule": None, "line": 0, "text": "default allow",
                         "action": "allow", "verdict": "allow",
                         "when": {"all": []}}
    identity = "lan\nredirect to wan"
    assert rules[-2]["key"] == f"{l7_rules.entry_key(identity):016x}"
    assert rules[-2]["tag"] == l7_rules.entry_tag(identity)
    assert rules[0]["text"] == (
      "drop if pkt.dst_port == 443 and tls.sni in blocked")
    assert rules[0]["line"] == 8
    assert rules[5]["to"] == "wan"

  def test_conditions(self):
    rules = self.zone["rules"]
    tcp = {"field": "pkt.proto", "op": "in", "values": [6, 17]}
    assert rules[0]["when"] == {"all": [
      tcp, {"field": "pkt.dst_port", "op": "eq", "value": 443},
      {"field": "tls.sni", "op": "in_table", "table": 0}]}
    assert rules[1]["when"]["all"][1:] == [
      {"field": "pkt.dst_port", "op": "in_table", "table": 1},
      {"field": "http.host", "op": "ends_with", "value": ".bad.example"}]
    assert rules[2]["when"]["all"][2] == {"any": [
      {"not": {"field": "tls.present", "op": "true"}},
      {"field": "tls.ech", "op": "eq", "value": "present"}]}
    assert rules[3]["when"]["all"][1:] == [
      {"field": "pkt.src_ip", "op": "in_table", "table": 2},
      {"field": "pkt.dst_port", "op": "in", "ranges": [[8000, 8099]]},
      {"field": "tls.alpn", "op": "contains", "value": "h2"}]
    assert rules[4]["when"] == {"all": [
      {"field": "pkt.proto", "op": "eq", "value": 17},
      {"field": "pkt.dst_port", "op": "eq", "value": 443}]}
    # pkt.zone is folded per zone.
    assert rules[5]["when"] == {"all": []}

  def test_names_are_normalised(self):
    doc = _ruleset('@xdp(x)\ndrop if pkt.dst_port == 443 and tls.sni == '
                   '"WWW.Example.COM."\n')
    when = doc["zones"]["x"]["rules"][0]["when"]
    assert when["all"][2] == {"field": "tls.sni", "op": "eq",
                              "value": "www.example.com"}

  def test_addresses(self):
    doc = _ruleset(
      '@xdp(x)\ndrop if pkt.dst_port == 443 and tls.present\n'
      "drop if pkt.dst_ip == 10.0.0.1\n"
      "drop if pkt.dst_ip6 in [2001:db8::/32]\n"
      "drop if pkt.src_ip in [192.0.2.7, 192.0.2.8]\n")
    rules = doc["zones"]["x"]["rules"]
    assert rules[1]["when"] == {"field": "pkt.dst_ip", "op": "eq",
                                "value": "10.0.0.1"}
    assert rules[2]["when"] == {"field": "pkt.dst_ip6", "op": "in",
                                "prefixes": ["2001:db8::/32"]}
    assert rules[3]["when"]["prefixes"] == ["192.0.2.7/32", "192.0.2.8/32"]
    _validate(doc)

  def test_no_ruleset_without_l7_rules(self):
    assert _ruleset("@xdp(x)\nallow\n") is None


class TestTheBundle:
  def test_l7_json_beside_the_manifest(self, tmp_path):
    prog = analyzer.analyze(parser.parse(GATEWAY))
    cli._emit_bundle_dir(prog, tmp_path, source=Path("p.fw"),
                         source_text=GATEWAY)
    doc = json.loads((tmp_path / "l7.json").read_text())
    _validate(doc)
    manifest = json.loads((tmp_path / "manifest.json").read_text())
    assert manifest["l7"]["ruleset"] == "l7.json"
    assert manifest["l7"]["zones"]["lan"]["fail"] == "bypass"

  def test_none_without_l7_rules(self, tmp_path):
    text = "zone a = [a0]\n@xdp(a)\nallow\n"
    prog = analyzer.analyze(parser.parse(text))
    cli._emit_bundle_dir(prog, tmp_path, source=Path("p.fw"),
                         source_text=text)
    assert not (tmp_path / "l7.json").exists()
    assert "l7" not in json.loads((tmp_path / "manifest.json").read_text())


class TestTheStamp:
  """The number every park writes into its copies, so f-l7 decides a
  copy by the ruleset its program was compiled with."""

  @staticmethod
  def _prog(text):
    return analyzer.analyze(parser.parse(text))

  def test_it_is_24_bits_and_never_0(self):
    s = l7ruleset.stamp(self._prog(GATEWAY))
    assert 0 < s <= l7_abi.STAMP_MAX

  def test_the_same_policy_gives_the_same_stamp(self):
    assert (l7ruleset.stamp(self._prog(GATEWAY))
            == l7ruleset.stamp(self._prog(GATEWAY)))

  def test_another_policy_another_stamp(self):
    other = GATEWAY.replace('".Bad.example"', '".Worse.example"')
    assert (l7ruleset.stamp(self._prog(GATEWAY))
            != l7ruleset.stamp(self._prog(other)))

  def test_a_rule_moved_past_the_park_changes_it(self):
    """The datapath's picks and f-l7's entries are numbered from the
    rules: another order is another ruleset."""
    other = GATEWAY.replace(
      "redirect to wan if pkt.zone == lan\nredirect to wan\n",
      "redirect to wan\n")
    assert (l7ruleset.stamp(self._prog(GATEWAY))
            != l7ruleset.stamp(self._prog(other)))

  def test_without_the_source_text_the_same(self):
    """The emitter has no text; the stamp it writes is l7.json's."""
    prog = self._prog(GATEWAY)
    assert (l7ruleset.ruleset(prog, GATEWAY)["stamp"]
            == l7ruleset.ruleset(prog, None)["stamp"])

  def test_none_without_l7_rules(self):
    assert l7ruleset.stamp(self._prog("zone a = [a0]\n@xdp(a)\nallow\n")) == 0

  def test_every_park_of_the_bundle_writes_l7_jsons(self, tmp_path):
    """Each object's C defines the stamp `l7.json` carries."""
    prog = self._prog(GATEWAY)
    cli._emit_bundle_dir(prog, tmp_path, source=Path("p.fw"),
                         source_text=GATEWAY)
    want = json.loads((tmp_path / "l7.json").read_text())["stamp"]
    sources = [p for p in tmp_path.glob("*.bpf.c")
               if "fwl_l7_fill" in p.read_text()]
    assert sources
    for src in sources:
      assert f"#define FWL_L7_STAMP 0x{want:06X}u" in src.read_text(), src

  def test_the_emitted_c_stamps_the_event(self):
    from fwl import emitter
    prog = self._prog(GATEWAY)
    files = emitter.emit_bundle(prog)
    text = next(t for t in files.values() if "fwl_l7_fill" in t)
    assert "s->ev.stamp[2] = (__u8)(FWL_L7_STAMP >> 16);" in text
    assert (f"#define FWL_L7_STAMP 0x{l7ruleset.stamp(prog):06X}u"
            in text)


class TestTheEntriesAcrossCompiles:
  """Each entry's `key` and `tag`: the way it forwards a flow it allows,
  whatever its place, so a flow decided by it before a reload is
  forwarded that way after (FWL_V04_SPEC.md § Layer 7, "A decided flow
  across a reload")."""

  @staticmethod
  def _entries(text):
    return {r["text"]: r for r in _ruleset(text)["zones"]["lan"]["rules"]}

  def test_a_rule_moved_keeps_its_key_and_tag(self):
    before = self._entries(GATEWAY)
    after = self._entries(GATEWAY.replace(
      "masquerade\n", "masquerade\ndrop if pkt.dst_port == 443 and "
      "tls.sni == \"x.example\"\n"))
    for text, r in before.items():
      if r["rule"] is not None:
        assert after[text]["rule"] == r["rule"] + 1
      assert ((after[text].get("key"), after[text].get("tag"))
              == (r.get("key"), r.get("tag")))

  def test_it_is_the_way_it_forwards_not_its_condition(self):
    rules = _ruleset(GATEWAY)["zones"]["lan"]["rules"]
    # Five drops, two redirects to wan, and the default no flow reaches.
    assert len({r["key"] for r in rules[:5]}) == 1
    assert rules[5]["key"] == rules[6]["key"] != rules[0]["key"]
    assert "key" not in rules[7] and "tag" not in rules[7]
    after = _ruleset(GATEWAY.replace('".Bad.example"', '".Worse.example"'))
    assert [r.get("key") for r in rules] == [
      r.get("key") for r in after["zones"]["lan"]["rules"]]

  def test_an_entry_no_flow_reaches_has_none(self):
    text = ("zone lan = [lan0]\nzone wan = [wan0]\n@xdp(lan)\n"
            "drop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
            "drop\nredirect to wan\n")
    rules = _ruleset(text)["zones"]["lan"]["rules"]
    assert ["key" in r for r in rules] == [True, True, False, False]
    _validate(_ruleset(text))

  def test_another_action_or_target_another_key(self):
    text = "zone lan = [lan0]\nzone wan = [wan0]\nzone dmz = [dmz0]\n" \
      "@xdp(lan)\n{} if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
    keys = {a: _ruleset(text.format(a))["zones"]["lan"]["rules"][0]["key"]
            for a in ("allow", "drop", "redirect to wan", "redirect to dmz")}
    assert len(set(keys.values())) == 4

  def test_the_default_forwards_as_a_rule_of_its_action(self):
    text = ("zone lan = [lan0]\n@xdp(lan)\ndrop if pkt.dst_port == 443 and "
            "tls.sni == \"a.example\"\nallow if pkt.proto == tcp and "
            "pkt.dst_port == 443\n")
    rules = _ruleset(text)["zones"]["lan"]["rules"]
    assert rules[1]["key"] == rules[2]["key"]

  def test_the_zone_is_in_it(self):
    a = _ruleset(GATEWAY)["zones"]["lan"]["rules"]
    b = _ruleset(GATEWAY.replace("lan", "lan2"))["zones"]["lan2"]["rules"]
    assert not ({r["key"] for r in a if "key" in r}
                & {r["key"] for r in b if "key" in r})

  def test_the_tag_is_the_dispatchs(self):
    """The tags `l7.json` gives f-l7 are the ones the cases read."""
    from fwl import emitter
    prog = analyzer.analyze(parser.parse(GATEWAY))
    text = emitter.emit_bundle(prog)["lan.bpf.c"]
    rules = l7ruleset.ruleset(prog, GATEWAY)["zones"]["lan"]["rules"]
    for k, r in enumerate(rules):
      if "tag" in r:
        assert f"case FWL_L7_LABEL({k}, 0x{r['tag']:04X}):" in text
      else:
        assert f"case FWL_L7_LABEL({k}," not in text
        assert f"    case {k}:\n" in text
    bypass = l7ruleset.ruleset(prog, GATEWAY)["zones"]["lan"]["bypass"]
    assert (f"case FWL_L7_LABEL(FWL_L7_RULE_BYPASS, "
            f"0x{rules[bypass]['tag']:04X}):") in text

  def test_never_0(self, monkeypatch):
    import hashlib

    class Zero:
      def __init__(self, _data):
        pass

      def digest(self):
        return bytes(32)
    monkeypatch.setattr(hashlib, "sha256", Zero)
    assert l7_rules.entry_tag("x") == 1


class TestTheReport:
  def test_one_line_per_zone(self):
    lines = l7ruleset.report(analyzer.analyze(parser.parse(GATEWAY)))
    assert lines == [
      "l7: zone 'lan' holds tcp/443 (rule 1), udp/443 (rule 1), "
      "tcp/table 1 (rule 2), tcp/8443,9443 (rule 3), udp/8443,9443 "
      "(rule 3), tcp/8000-8099 (rule 4), udp/8000-8099 (rule 4) for f-l7; "
      "f-l7 "
      "decides rules 1-7 and the default once per flow; fail bypass: "
      "allowed uninspected while f-l7 is gone"]

  def test_nothing_without_l7_rules(self):
    assert l7ruleset.report(
      analyzer.analyze(parser.parse("@xdp(x)\nallow\n"))) == []


TAIL = """\
table names { kind = fqdn max = 16 source = "/var/lib/f/names.txt" }
table iso { kind = ident max = 16 source = "/var/lib/f/iso.txt" }
endpoints pods
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
drop if pkt.dst_port == 443 and tls.sni == "bad.example"
allow if pkt.dst_port == 443 and tls.sni in names
allow if not (pkt.endpoint in iso)
drop
"""


class TestTheDatapathTail:
  """Rule 10's tail in the ruleset: where it starts, its entries never
  f-l7's to read, and the tables only it reads not given to f-l7."""

  def test_it_validates_and_says_where_it_starts(self):
    doc = _ruleset(TAIL)
    _validate(doc)
    zone = doc["zones"]["pods"]
    assert zone["tail"] == 2
    assert [r["rule"] for r in zone["rules"]] == [1, 2, 3, 4, None]
    assert [r["when"] for r in zone["rules"][2:4]] == [{"any": []}] * 2
    # The default is as ever.
    assert zone["rules"][-1]["when"] == {"all": []}

  def test_f_l7_is_not_given_the_tails_tables(self):
    assert [t["name"] for t in _ruleset(TAIL)["tables"].values()] == [
      "names"]

  def test_none_where_f_l7_reads_the_tail(self):
    zone = _ruleset(TAIL.replace("not (pkt.endpoint in iso)",
                                 "pkt.dst_ip in 10.0.0.0/8"))["zones"]["pods"]
    assert "tail" not in zone

  def test_the_report_says_who_decides_what(self):
    lines = l7ruleset.report(analyzer.analyze(parser.parse(TAIL)))
    assert lines == [
      # Rules on tls.* naming no protocol hold QUIC in pods' zones too.
      "l7: zone 'pods' holds tcp/443 (rule 1), udp/443 (rule 1), "
      "tcp/443 (rule 2), udp/443 (rule 2) for f-l7; "
      "f-l7 decides rules 1-2, and by the datapath's reading of rule 3 on "
      "and the default once per flow; fail closed: held while f-l7 is "
      "gone"]

  def test_the_schema_bounds_it(self):
    doc = _ruleset(TAIL)
    for bad in (0, "2", 253):
      doc["zones"]["pods"]["tail"] = bad
      with pytest.raises(jsonschema.ValidationError):
        _validate(doc)
