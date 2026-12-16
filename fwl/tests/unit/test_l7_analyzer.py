"""The Layer 7 analysis, the hold predicate, the dispatch, the oracles.

LAYER7_PHASE1.md milestone 2. The analyzer's rules 1 to 9 are refused
in test_l7_syntax.py; here: what the analyzer gives a block that holds
flows (the park's position, its hold predicate, its bypass rule), the
warnings, the C the emitter writes for it (the dispatch on `l7_rule`,
the pending path, L7 rules left out of the path of a packet the block
does not hold), and planted defects in each oracle, each of which must
turn the corpus groups 58_l7 and 59_l7_sequences red. The BPF half of
the planted defects needs CAP_BPF; run as root in a network namespace
of its own (`sudo unshare -n`).
"""
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, emitter, interpreter
from fwl import l7_abi, l7_rules, l7_standin, l7park, log_abi, parser, pkt
from fwl import runner

_CORPUS = Path(__file__).resolve().parents[1] / "corpus"
_SEQ = sorted((_CORPUS / "59_l7_sequences").glob("*.pkt"))
_SINGLE = sorted(p for p in (_CORPUS / "58_l7").glob("*.pkt")
                 if not p.name.startswith("error_"))
# The corpus case of a datapath tail (rule 10).
_TAIL = [_CORPUS / "61_l7_endpoints" /
         "seq_pods_the_datapath_tail_decides.pkt"]
_SKIP_NO_BPF = pytest.mark.skipif(
  not bpf_runner._can_load_bpf(), reason="needs CAP_BPF to run BPF")

GATEWAY = """\
table blocked { kind = fqdn max = 16 source = "/var/lib/f/blocked.txt" }
zone lan = [lan0]
zone wan = [wan0]
zone dmz = [dmz0]
@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked
redirect to dmz if pkt.dst_ip in [192.168.50.0/24] and pkt.dst_port == 443 \
and tls.sni ends_with ".internal"
drop if pkt.proto == udp and pkt.dst_port == 443
redirect to wan
@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""


def _analyze(text: str) -> ast.Program:
  return analyzer.analyze(parser.parse(text))


def _main(src: str) -> str:
  """The entry program's body: in a block with a park, the function
  `l7park.wrap` made of it (milestone 7)."""
  wrapped = src.find(f"int fwl_prog{l7park.BODY_SUFFIX}(struct xdp_md")
  return src[wrapped if wrapped >= 0 else src.index('SEC("xdp")'):]


class TestThePark:
  def test_position_is_the_first_l7_rule(self):
    park = _analyze(GATEWAY).programs[0].l7_park
    assert park.position == 2 and park.dispatch and not park.fail_open

  def test_a_block_without_l7_rules_has_none(self):
    assert _analyze(GATEWAY).programs[1].l7_park is None

  def test_the_hold_is_the_packet_part_with_tcp_and_udp(self):
    # A rule on tls.* naming no protocol holds TLS on TCP and in QUIC.
    hold = _analyze(GATEWAY).programs[0].l7_park.hold
    assert isinstance(hold, ast.OrOp) and len(hold.operands) == 2
    first, second = hold.operands
    assert first.operands[0].field.name == ast.FIELD_PROTO
    assert first.operands[0].op == "in"
    assert [i.proto for i in first.operands[0].operand.items] == [
      ast.Proto.TCP, ast.Proto.UDP]
    assert [c.field.name for c in first.operands[1:]] == [
      ast.FIELD_DST_PORT]
    assert [c.field.name for c in second.operands[1:]] == [
      ast.FIELD_DST_IP, ast.FIELD_DST_PORT]
    assert not l7_rules.reads_l7(hold)

  def test_identical_packet_parts_hold_once(self):
    park = _analyze(
      "@xdp(x)\ndrop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
      "drop if pkt.dst_port == 443 and tls.alpn contains \"h3\"\n"
      ).programs[0].l7_park
    assert isinstance(park.hold, ast.AndOp)

  def test_http_alone_holds_tcp(self):
    park = _analyze(
      "@xdp(x)\ndrop if pkt.dst_port == 80 and http.host == \"a.example\"\n"
      ).programs[0].l7_park
    proto = park.hold.operands[0]
    assert proto.op == "==" and proto.operand.proto == ast.Proto.TCP

  @pytest.mark.parametrize("proto", ["tcp", "udp"])
  def test_a_named_protocol_holds_it_alone(self, proto):
    park = _analyze(
      f"@xdp(x)\ndrop if pkt.proto == {proto} and pkt.dst_port == 443 and "
      "tls.sni == \"a.example\"\n").programs[0].l7_park
    assert l7_rules.rule_protos(
      _analyze(f"@xdp(x)\ndrop if pkt.proto == {proto} and pkt.dst_port == "
               "443 and tls.present\n").programs[0].rules[0]) == (proto,)
    assert len(park.hold.operands) == 2

  def test_a_written_protocol_is_not_doubled(self):
    park = _analyze(
      "@xdp(x)\ndrop if pkt.proto == tcp and pkt.dst_port == 443 and "
      "tls.present\n").programs[0].l7_park
    assert len(park.hold.operands) == 2

  def test_l7_is_replaced_by_the_hold(self):
    zp = _analyze(GATEWAY).programs[0]
    shortcut = zp.rules[0].condition
    assert not any(isinstance(n, ast.L7Held)
                   for n in l7_rules.walk(shortcut))
    assert l7_rules._key(shortcut.operands[1].inner) == l7_rules._key(
      zp.l7_park.hold)

  def test_bypass_names_the_one_forwarding_rule(self):
    zp = _analyze(
      "zone lan = [lan0] { l7_unavailable = bypass }\nzone wan = [wan0]\n"
      "@xdp(lan)\ndrop if pkt.dst_port == 443 and tls.sni == \"a.example\"\n"
      "drop if pkt.proto == udp\nredirect to wan\n").programs[0]
    assert zp.l7_park.fail_open and zp.l7_park.bypass == 2

  def test_bypass_with_nothing_forwarding_is_the_default(self):
    zp = _analyze(
      "zone lan = [lan0] { l7_unavailable = bypass }\n"
      "@xdp(lan)\ndrop if pkt.dst_port == 443 and tls.present\n"
      "default drop\n").programs[0]
    assert zp.l7_park.bypass == 1


TAIL = """\
table names { kind = fqdn max = 16 source = "/n" }
table seen { kind = ipv4 max = 16 ttl = 60 }
table ok { kind = cidr4 max = 16 source = "/o" }
endpoints pods
@tc_ingress(pods)
allow if conntrack(pkt).state in [established, related] and not l7
drop if pkt.dst_port == 443 and tls.sni == "bad.example"
allow if pkt.dst_port == 443 and tls.sni in names
allow if pkt.dst_ip in ok
allow if pkt.src_ip in seen
drop
"""


class TestTheDatapathTail:
  """Rule 10: what follows the last L7 rule may read what the datapath
  reads, and the park then reads it for f-l7 (`L7Park.tail`)."""

  def _park(self, text=TAIL):
    p = _analyze(text)
    return next(z for z in p.programs if z.l7_park is not None)

  def test_it_starts_after_the_last_l7_rule(self):
    zp = self._park()
    assert zp.l7_park.position == 1 and zp.l7_park.tail == 3

  def test_a_tail_f_l7_reads_is_f_l7s(self):
    zp = self._park(TAIL.replace("allow if pkt.src_ip in seen\n", ""))
    assert zp.l7_park.tail is None

  def test_an_identity_or_a_pair_makes_one(self):
    for rule in ("allow if pkt.endpoint in iso\n",
                 "allow if (pkt.endpoint, ident(pkt.dst_ip, ipc)) in pol\n",
                 "allow if ident(pkt.dst_ip, ipc) == 7\n"):
      text = TAIL.replace("allow if pkt.src_ip in seen\n", rule).replace(
        "endpoints pods\n",
        'table iso { kind = ident max = 4 source = "/i" }\n'
        'table ipc { kind = cidr4 value = ident max = 4 source = "/c" }\n'
        'table pol { kind = policy max = 4 source = "/p" }\n'
        "endpoints pods\n")
      assert self._park(text).l7_park.tail == 3, rule

  def test_the_c_picks_the_entry_plus_one_for_the_copy(self):
    src = emitter.emit_bundle(_analyze(TAIL))["pods.tc_ingress.bpf.c"]
    pick = src[src.index("__u32 fwl_l7t = "):]
    pick = pick[:pick.index(";\n")]
    # Entries from the park: 2 the allow by `ok`, 3 by `seen`, 4 the
    # drop; plus one.
    assert pick.count(" ? ") == 2
    assert " ? 3u : " in pick and pick.endswith(" ? 4u : 5u")
    assert pick.index("dst_ip") < pick.index("3u") < pick.index("src_ip")
    assert "fwl_l7_park(ctx, 0x" in src and ", fwl_l7t, 0, &fwl_l7r)" in src

  def test_without_one_the_copy_carries_none(self):
    src = emitter.emit_bundle(_analyze(
      TAIL.replace("allow if pkt.src_ip in seen\n", "")))[
        "pods.tc_ingress.bpf.c"]
    assert "fwl_l7t" not in src and ", 0, &fwl_l7r)" in src

  def test_the_interpreter_decides_by_the_pick(self):
    zp = self._park()
    wire = {"proto": "tcp", "ether_type": 0x0800, "src_ip": "10.0.0.2",
            "dst_ip": "203.0.113.9", "src_port": 40000, "dst_port": 443}
    facts = l7_standin.Facts(tls_present=True, sni="other.example")
    data = {"names": ["good.example=1"], "ok": [], "seen": []}
    # A rule by name decides whatever the pick.
    assert interpreter.l7_decide(
      zp, wire, l7_standin.Facts(tls_present=True, sni="bad.example"),
      data, tail=3) == (3, 0)
    assert interpreter.l7_decide(zp, wire, facts, data, tail=3) == (2, 2)
    assert interpreter.l7_decide(zp, wire, facts, data, tail=4) == (2, 3)
    assert interpreter.l7_decide(zp, wire, facts, data, tail=5) == (3, 4)
    # None, or one before the tail: denied by no rule.
    for bad in (0, 1, 2, 7):
      assert interpreter.l7_decide(zp, wire, facts, data, tail=bad) == (
        3, l7_abi.RULE_NONE)
    # Without one (explain), read from the packet itself.
    assert interpreter.l7_decide(
      zp, dict(wire, src_ip="10.0.0.9"), facts,
      dict(data, seen=["10.0.0.9"])) == (2, 3)


def _warnings(text: str) -> list[str]:
  return [w.message for w in _analyze(text).warnings]


class TestWarnings:
  def test_quic_held_is_quiet(self):
    # Phase 2: a rule on tls.sni naming no protocol holds QUIC too.
    msgs = _warnings("@xdp(x)\ndrop if pkt.dst_port == 443 and tls.sni == "
                     "\"a.example\"\nallow\n")
    assert not any("UDP/443" in m for m in msgs)

  def test_quic_passes_rules_for_tcp_alone(self):
    msgs = _warnings("@xdp(x)\ndrop if pkt.proto == tcp and pkt.dst_port == "
                     "443 and tls.sni == \"a.example\"\nallow\n")
    assert any("UDP/443" in m and "hold TCP alone" in m for m in msgs)

  def test_quic_dropped_is_quiet(self):
    msgs = _warnings("@xdp(x)\ndrop if pkt.proto == udp and pkt.dst_port "
                     "== 443\ndrop if pkt.dst_port == 443 and tls.sni == "
                     "\"a.example\"\nallow\n")
    assert not any("UDP/443" in m for m in msgs)

  def test_quic_dropped_after_the_l7_rules_is_quiet(self):
    msgs = _warnings(GATEWAY)
    assert not any("UDP/443" in m for m in msgs)

  def test_quic_under_default_drop_is_quiet(self):
    msgs = _warnings("@xdp(x)\nallow if pkt.dst_port == 443 and tls.sni == "
                     "\"a.example\"\ndefault drop\n")
    assert not any("UDP/443" in m for m in msgs)

  def test_quic_without_sni_rules_is_quiet(self):
    msgs = _warnings("@xdp(x)\ndrop if pkt.dst_port == 80 and http.host == "
                     "\"a.example\"\nallow\n")
    assert not any("UDP/443" in m for m in msgs)

  def test_an_allow_list_by_sni(self):
    msgs = _warnings("@xdp(x)\nallow if pkt.dst_port == 443 and tls.sni == "
                     "\"a.example\"\ndefault drop\n")
    assert any("Encrypted Client Hello" in m for m in msgs)

  def test_a_deny_list_is_quiet(self):
    msgs = _warnings("@xdp(x)\ndrop if pkt.dst_port == 443 and tls.sni == "
                     "\"a.example\"\ndrop if pkt.proto == udp\nallow\n")
    assert not any("Encrypted Client Hello" in m for m in msgs)

  def test_the_shortcut_with_not_l7_is_quiet(self):
    # Without it the shortcut is refused (test_l7_syntax.py
    # TestEstablishedShortcut).
    assert not any("not l7" in m for m in _warnings(GATEWAY))

  def test_attributes_without_l7_rules(self):
    msgs = _warnings("zone lan = [lan0] { l7_names = all }\n@xdp(lan)\n"
                     "allow\n")
    assert any("does nothing" in m for m in msgs)


class TestTheEmittedC:
  def _lan(self, text: str = GATEWAY) -> str:
    return _main(emitter.emit_bundle(_analyze(text))["lan.bpf.c"])

  def _tags(self, text: str = GATEWAY) -> list[int]:
    zp = next(z for z in _analyze(text).programs if z.zone_name == "lan")
    return l7_rules.ruleset_tags(zp, zp.l7_park.position)

  def test_the_dispatch_has_a_case_per_ruleset_entry(self):
    body = self._lan()
    tags = self._tags()
    switch = body[body.index("switch (fwl_l7r)"):]
    switch = switch[:switch.index("case FWL_L7_RULE_NONE:")]
    # Each entry by its label (its index and its tag) and by its index
    # alone, as an f-l7 from before the tags writes it; the default,
    # after the unconditional `redirect to wan`, by its index alone.
    assert switch.count("case ") == 9
    assert tags[4] == 0 and "    case 4:\n" in switch
    assert (f"case FWL_L7_LABEL(1, 0x{tags[1]:04X}):\n    case 1:\n  {{\n"
            "    return fwl_redirect_dmz(ctx);") in switch
    assert (f"case FWL_L7_LABEL(3, 0x{tags[3]:04X}):\n    case 3:\n  {{\n"
            "    return fwl_redirect_wan(ctx);") in switch
    assert (f"case FWL_L7_LABEL(0, 0x{tags[0]:04X}):\n    case 0:\n  {{\n"
            "    return XDP_DROP;") in switch

  def test_a_label_no_case_is_dropped_and_counted(self):
    body = self._lan()
    held = body[body.index("switch (fwl_l7r)"):]
    default = held[held.index("    default:\n"):]
    default = default[:default.index("    }\n")]
    assert "FWL_L7_ST_RULE_MOVED" in default
    assert "return XDP_DROP;" in default
    # A zone that fails closed never forwards one while f-l7 is gone.
    assert "fwl_l7_stale" not in default

  def test_the_bypass_case(self):
    text = ("zone lan = [lan0] { l7_unavailable = bypass }\nzone wan = "
            "[wan0]\n@xdp(lan)\ndrop if pkt.dst_port == 443 and tls.sni == "
            "\"a.example\"\ndrop if pkt.proto == udp\nredirect to wan\n")
    body = self._lan(text)
    tag = self._tags(text)[2]
    assert (f"case FWL_L7_LABEL(FWL_L7_RULE_BYPASS, 0x{tag:04X}):\n"
            "    case FWL_L7_RULE_BYPASS:\n  {\n    return fwl_redirect_wan"
            in body)
    # The park writes the bypass entry's tag beside FWL_L7_RULE_BYPASS:
    # the fail mode it is told.
    call = f"fwl_l7_park(ctx, 0x{log_abi.zone_id('lan'):08X}u, 0x{tag:04X},"
    assert call in body
    # f-l7 gone: a flow decided by an entry this block does not have is
    # forwarded the bypass's way, as an undecided one's data is.
    held = body[body.index("switch (fwl_l7r)"):]
    default = held[held.index("    default:\n"):]
    assert default.index("fwl_l7_stale(bpf_ktime_get_ns())") < default.index(
      "fwl_redirect_wan") < default.index("FWL_L7_ST_RULE_MOVED")

  def test_the_l7_rules_are_not_in_the_unheld_path(self):
    body = self._lan()
    after = body[body.rindex("  }\n  if ((((v4_ok || v6_ok) && (proto == "
                             "IPPROTO_UDP"):]
    assert "fwl_redirect_dmz" not in after

  def test_the_pending_path_keeps_forwarding_l7_rules_by_packet_part(self):
    body = self._lan()
    held = body[body.index("switch (fwl_l7r)"):]
    pending = held[held.index("FWL_L7_ST_RULE_MOVED"):]
    assert "fwl_redirect_dmz(ctx)" in pending
    assert pending.index("fwl_redirect_dmz") < pending.index(
      "fwl_redirect_wan")

  def test_no_map_for_a_table_only_f_l7_reads(self):
    files = emitter.emit_bundle(_analyze(GATEWAY))
    for src in files.values():
      assert "fwl_tbl_0" not in src

  def test_the_park_follows_the_masquerade(self):
    body = self._lan()
    assert body.index("fwl_masquerade(ctx)") < body.index("fwl_l7_park(ctx")


class TestTheInterpreter:
  def _zp(self):
    return _analyze(
      "table b { kind = fqdn max = 4 source = \"/b\" }\n"
      "@xdp(x)\ndrop if pkt.dst_port == 443 and tls.sni in b\n"
      "drop if pkt.dst_port == 443 and tls.alpn contains \"h2\" and "
      "tls.ech == present\n"
      "drop if pkt.dst_port == 443 and not tls.present\n"
      "allow if pkt.dst_port == 443 and tls.sni != \"c.example\"\n"
      "allow\n")

  def _decide(self, **facts):
    wire = {"proto": "tcp", "ether_type": 0x0800, "src_ip": "10.0.0.2",
            "dst_ip": "203.0.113.9", "src_port": 40000, "dst_port": 443}
    return interpreter.l7_decide(self._zp(), wire,
                                 l7_standin.Facts(**facts),
                                 {"b": ["*.tiktok.com=1"]})

  def test_a_table(self):
    assert self._decide(tls_present=True, sni="www.tiktok.com") == (3, 0)

  def test_not_under_a_wildcard(self):
    assert self._decide(tls_present=True, sni="tiktok.com")[1] == 3

  def test_alpn_and_ech(self):
    assert self._decide(tls_present=True, sni="a.example", alpn=("h2",),
                        ech="present") == (3, 1)
    assert self._decide(tls_present=True, sni="a.example", alpn=("h2",),
                        ech="none")[1] == 3

  def test_absent_is_false_ne_included(self):
    # No SNI: `tls.sni != "c.example"` is false, so the last rule decides.
    assert self._decide(tls_present=True) == (2, 4)

  def test_not_present(self):
    assert self._decide() == (3, 2)


def _red(paths, bpf: bool) -> bool:
  for path in paths:
    res = runner.run_case(pkt.load(path), bpf=bpf)
    if any(o.status == "fail" for o in res.oracles):
      return True
  return False


class TestTheCorpusAgrees:
  @pytest.mark.parametrize("path", _SEQ + _SINGLE, ids=lambda p: p.name)
  def test_interpreter(self, path):
    res = runner.run_case(pkt.load(path), bpf=False)
    assert all(o.status == "pass" for o in res.oracles), res.oracles


class TestPlantedDefectsInTheInterpreter:
  """Each defect must turn a case red: what a case would show only if
  the construct were really there."""

  def test_never_held(self, monkeypatch):
    monkeypatch.setattr(interpreter, "_l7_holds", lambda *a: False)
    assert _red(_SEQ, bpf=False)

  def test_an_l7_comparison_always_false(self, monkeypatch):
    monkeypatch.setattr(interpreter, "_eval_l7", lambda *a: False)
    assert _red(_SEQ, bpf=False)

  def test_f_l7_never_decides(self, monkeypatch):
    monkeypatch.setattr(l7_standin.Standin, "copy", lambda *a, **k: None)
    assert _red(_SEQ, bpf=False)

  def test_no_dispatch(self, monkeypatch):
    monkeypatch.setattr(interpreter, "_L7_DECIDED", frozenset())
    assert _red(_SEQ, bpf=False)

  def test_the_park_picks_nothing_from_the_tail(self, monkeypatch):
    assert not _red(_TAIL, bpf=False)
    monkeypatch.setattr(interpreter, "l7_tail_pick", lambda *a: 0)
    assert _red(_TAIL, bpf=False)

  def test_held_flows_not_held_apart_from_the_rules(self, monkeypatch):
    real = interpreter._l7_reads
    monkeypatch.setattr(interpreter, "_l7_reads",
                        lambda n: False if n is None else real(n) and False)
    assert _red(_SEQ + _SINGLE, bpf=False)


@_SKIP_NO_BPF
class TestPlantedDefectsInTheObject:
  def test_the_corpus_is_green_first(self):
    assert not _red(_SEQ + _SINGLE, bpf=True)

  def test_no_dispatch(self, monkeypatch):
    real = emitter._l7_dispatch

    def none(*a):
      _, pending, _, tag = real(*a)
      return [], pending, None, tag
    monkeypatch.setattr(emitter, "_l7_dispatch", none)
    assert _red(_SEQ, bpf=True)

  def test_no_park(self, monkeypatch):
    monkeypatch.setattr(emitter.l7park, "park_call", lambda *a, **kw: "")
    assert _red(_SEQ + _SINGLE, bpf=True)

  def test_f_l7_never_decides(self, monkeypatch):
    monkeypatch.setattr(l7_standin.Standin, "copy", lambda *a, **k: None)
    assert _red(_SEQ, bpf=True)

  def test_the_park_picks_a_fixed_entry(self, monkeypatch):
    assert not _red(_TAIL, bpf=True)
    real = emitter._l7_tail_pick
    monkeypatch.setattr(emitter, "_l7_tail_pick",
                        lambda *a: None if real(*a) is None else "3u")
    assert _red(_TAIL, bpf=True)
