"""What this box's own resolver answers, learned for its clients
(FWL_V04_SPEC.md § DNS-observed tables, "This box's own resolver").

A gateway that answers its LAN's DNS itself (dnsmasq, `einheit-f set
dns lan`) sends its answers through the local stack, which no @xdp
block sees. `box_resolver = true` on a `kind = dns` table has the
bundle's egress tracker, at the clsact egress of every interface the
XDP is on, learn each such answer (UDP from port 53, from a socket of
the box's) for the client it is sent to.

`tests/corpus/66_dns_observe_box` runs every case through the spec,
the interpreter and BPF_PROG_TEST_RUN (a sched_cls run carries a socket,
so the tracker's gate admits it), each sequence crossing the tracker:
the box's answer leaving on the LAN, then the client's connection
decided by what it was told. This file holds the language, the objects
and the manifest, and plants defects in each oracle that must turn a
corpus case red in the oracle they were planted in.
"""

import re
from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, dns_model, emitter, interpreter
from fwl import parser, pkt
from fwl import runner as fwl_runner
from fwl.errors import FwlException

from .test_dns_observe import _red
from .test_services import _SKIP_NO_BPF

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "66_dns_observe_box")
_CASES = sorted(_DIR.glob("*.pkt"))


def _cases(*names: str) -> list[Path]:
  out = [p for p in _CASES if p.stem.startswith(names)]
  assert len(out) >= len(names), (names, out)
  return out


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _source() -> str:
  return pkt.load(_cases("seq_the_boxs_answer_decides")[0]).source_fw


def _sub(text: str, pairs) -> str:
  """`text` with each (old, new) replaced once, each required."""
  for old, new in pairs:
    assert text.count(old) == 1, old
    text = text.replace(old, new)
  return text


def _refused(text: str, words: str) -> None:
  with pytest.raises(FwlException) as exc:
    _program(text)
  assert words in exc.value.error.message, exc.value.error.message


def _map_decl(src: str, name: str) -> str:
  m = re.search(r"struct \{[^{}]*\} " + name + r' SEC\("\.maps"\);', src)
  assert m, name
  return m.group(0)


class TestTheLanguage:
  """The attribute, the keying, the refusals and the report."""

  def test_it_keys_the_table_by_client(self):
    program = _program(_source())
    decl = next(t for t in program.tables if t.name == "resolved")
    assert decl.box_resolver and decl.dns_key == ast.DNS_KEY_CLIENT
    refs = [r for r in analyzer.table_refs(program)
            if r.resolved == "resolved"]
    assert refs and all(r.dns_client for r in refs)

  def test_every_xdp_block_carries_the_tables(self):
    program = _program(_source())
    assert [zp.zone_name for zp in program.programs if zp.box_dns] == [
      "lan", "wan"]
    (ref,) = analyzer.box_dns_refs(program)
    assert ref.resolved == "resolved" and ref.names.resolved == "names"
    assert ref.ttl == (5, 300)

  def test_false_is_the_default_and_says_so(self):
    text = _source().replace("box_resolver = true", "box_resolver = false")
    with pytest.raises(FwlException) as exc:
      _program(text)
    # With nothing learning into it the table is refused as before.
    assert "no rule observes into it" in exc.value.error.message

  def test_only_a_dns_table_takes_it(self):
    text = _sub(_source(), [("  writable = true\n}\ntable resolved",
                             "  writable = true\n  box_resolver = true\n"
                             "}\ntable resolved")])
    with pytest.raises(FwlException) as exc:
      parser.parse(text)
    assert "only a DNS-observed table" in exc.value.error.message

  def test_it_is_true_or_false(self):
    text = _source().replace("box_resolver = true", "box_resolver = 1")
    with pytest.raises(FwlException) as exc:
      parser.parse(text)
    assert "'box_resolver = true' or" in exc.value.error.message

  def test_its_names_are_an_fqdn_table(self):
    text = _sub(_source(), [
      ("  kind = fqdn\n  max = 64\n", "  kind = cidr4\n  max = 64\n")])
    _refused(text, "the names a DNS-observed table classes answers by")

  def test_a_unit_with_no_xdp_block_is_refused(self):
    text = (
      "table names { kind = fqdn max = 8 source = \"/n.txt\" }\n"
      "table resolved { kind = dns names = names max = 8 ttl = 60 "
      "box_resolver = true }\n"
      "endpoints pods\n"
      "@tc_egress(pods)\n"
      "allow\n")
    _refused(text, "This unit has none")

  def test_an_endpoint_observe_beside_it_is_refused(self):
    text = (
      "table names { kind = fqdn max = 8 source = \"/n.txt\" }\n"
      "table servers { kind = cidr4 max = 8 source = \"/s.txt\" }\n"
      "table resolved { kind = dns names = names max = 8 ttl = 60 "
      "box_resolver = true }\n"
      "zone lan = [lan0]\n"
      "endpoints pods\n"
      "@tc_egress(pods)\n"
      "observe dns_responses into resolved if pkt.src_ip in servers\n"
      "allow\n"
      "@xdp(lan)\n"
      "drop if ident(pkt.dst_ip, resolved) == 1\n"
      "allow\n")
    _refused(text, "One table is keyed one way")

  def test_an_xdp_observe_beside_it_is_one_table(self):
    text = _sub(_source(), [(
      "@xdp(wan)\n",
      "@xdp(wan)\nobserve dns_responses into resolved if "
      "conntrack(pkt).state == established\n")])
    program = _program(text)
    lines = analyzer.dns_report(program)
    assert len(lines) == 1, lines
    assert "zone 'wan' @xdp" in lines[0]
    assert "this box's own resolver" in lines[0]

  def test_the_compile_report(self):
    (line,) = analyzer.dns_report(_program(_source()))
    assert line.startswith(
      "dns: this box's own resolver (the egress tracker) learns answers "
      "into 'resolved'")
    assert "keyed by the client address" in line
    assert "read in zone 'lan' @xdp" in line


class TestTheObjects:
  """The zone objects declare the maps; the tracker writes them."""

  def test_the_manifest_row(self):
    program = _program(_source())
    rows = cli._manifest_tables(program)["tables"]
    assert rows["resolved"]["key"] == "client"
    assert rows["resolved"]["map"].startswith("fwl_dnc_")
    assert rows["resolved"]["referenced"] is True
    assert rows["names"]["referenced"] is True

  def test_every_zone_object_declares_the_maps(self):
    program = _program(_source())
    decl = next(t for t in program.tables if t.name == "resolved")
    learned = emitter.MapNames().learned_map(decl)
    files = emitter.emit_bundle(program)
    tracker = files[emitter.EGRESS_TRACKER_SOURCE]
    for zone in ("lan.bpf.c", "wan.bpf.c"):
      for name in (learned, "fwl_tbl_0"):
        # Byte for byte the tracker's, pinned: one kernel map each.
        assert _map_decl(files[zone], name) == _map_decl(tracker, name)
        assert "LIBBPF_PIN_BY_NAME" in _map_decl(tracker, name)
      assert "_observe(" not in files[zone]

  def test_the_tracker_learns_before_it_tracks(self):
    src = emitter.emit_bundle(_program(_source()))[
      emitter.EGRESS_TRACKER_SOURCE]
    assert "fwl_tbl_1_observe(struct __sk_buff *ctx)" in src
    assert "bpf_skb_load_bytes(ctx, 30, s->c.client, 4)" in src
    assert "bpf_skb_load_bytes(ctx, 38, s->c.client, 16)" in src
    gate = src.index("skb->sk == NULL")
    call = src.index("fwl_tbl_1_observe(skb);")
    track = src.index("bpf_map_lookup_elem(&conntrack, &fwd)")
    assert gate < call < track
    # Its scratch is its own.
    assert "LIBBPF_PIN_BY_NAME" not in _map_decl(src, "fwl_dns_scratch")

  def test_a_unit_that_reads_no_conntrack_tracks_nothing(self):
    path = _cases("seq_a_unit_that_reads_no_conntrack")[0]
    program = _program(pkt.load(path).source_fw)
    assert not emitter.bundle_reads_conntrack(program)
    assert emitter.bundle_needs_egress_tracker(program)
    src = emitter.emit_bundle(program)[emitter.EGRESS_TRACKER_SOURCE]
    assert "conntrack" not in src.split("SEC(\"tc\")")[1]
    assert not re.search(r'\} conntrack SEC\("\.maps"\)', src)
    assert "fwl_tbl_1_observe(skb);" in src

  def test_without_the_attribute_the_tracker_is_unchanged(self):
    """A unit with no such table gets the tracker it always had."""
    src = emitter.emit_egress_tracker()
    assert "BOX_DNS" not in src and "CT_PART" not in src
    assert "_observe(" not in src
    assert src == emitter.emit_egress_tracker(box_dns=(), ct=True)


# Cases each part decides.
_LEARN = _cases("seq_the_boxs_answer_decides", "seq_the_boxs_answer_expires",
                "seq_a_unit_that_reads_no_conntrack")
_V6 = _cases("seq_the_boxs_answer_over_ipv6")
_PORT = _cases("seq_only_an_answer_from_port_53")
_NO_CT = _cases("seq_a_unit_that_reads_no_conntrack")
_CT = _cases("seq_the_boxs_answer_decides", "seq_the_boxs_own_query")


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_cases("seq_")) >= 7

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _LEARN + _V6, ids=lambda p: p.stem)
  def test_an_interpreter_that_learns_nothing_goes_red(
      self, monkeypatch, path):
    real = interpreter.box_egress

    def blind(program, packet, conntrack, table_data):
      packet = dict(packet, _frame=None)
      real(program, packet, conntrack, table_data)
    monkeypatch.setattr(interpreter, "box_egress", blind)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_an_interpreter_keyed_by_the_box_goes_red(
      self, monkeypatch, path):
    real = interpreter.box_egress

    def by_source(program, packet, conntrack, table_data):
      real(program, dict(packet, dst_ip=packet["src_ip"]), conntrack,
           table_data)
    monkeypatch.setattr(interpreter, "box_egress", by_source)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _PORT, ids=lambda p: p.stem)
  def test_an_interpreter_deaf_to_the_port_goes_red(
      self, monkeypatch, path):
    real = dns_model.parse
    monkeypatch.setattr(dns_model, "parse",
                        lambda frame, src_port=None: real(frame, 53))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _NO_CT, ids=lambda p: p.stem)
  def test_an_interpreter_that_always_tracks_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_bundle_reads_conntrack",
                        lambda program: True)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _cases("seq_the_boxs_answer_decides"),
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_keeps_a_reply_unreplied_goes_red(
      self, monkeypatch, path):
    def keep(self, packet):
      key = interpreter._ct_key(packet)
      proto, src, dst, sport, dport = key
      if (proto, dst, src, dport, sport) not in self._fwd:
        self._fwd.setdefault(key, interpreter.CT_TRACKED)
    monkeypatch.setattr(interpreter.ConntrackTable, "egress_track", keep)
    _red(path, "interpreter")

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _LEARN + _V6, ids=lambda p: p.stem)
  def test_a_tracker_that_never_calls_the_observe_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_EGRESS_BOX_CALL", "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_a_tracker_keyed_by_the_box_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(
      emitter, "_DNS_OBSERVE_CLIENT_TC_V4",
      emitter._DNS_OBSERVE_CLIENT_TC_V4.replace("ctx, 30,", "ctx, 26,"))
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _V6, ids=lambda p: p.stem)
  def test_a_tracker_keyed_by_the_ipv6_box_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(
      emitter, "_DNS_OBSERVE_CLIENT_TC_V6",
      emitter._DNS_OBSERVE_CLIENT_TC_V6.replace("ctx, 38,", "ctx, 22,"))
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _NO_CT, ids=lambda p: p.stem)
  def test_a_tracker_that_always_tracks_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "bundle_reads_conntrack",
                        lambda program: True)
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CT, ids=lambda p: p.stem)
  def test_a_tracker_that_tracks_nothing_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(emitter, "bundle_reads_conntrack",
                        lambda program: False)
    _red(path, "bpf")


class TestHeldAnswers:
  """`state.dns`: the answers a table holds before the packet, which
  `show verdict` hands the interpreter from a live box's listing."""

  def test_the_listing_is_what_a_case_takes(self):
    seed = pkt.parse_dns_seed({"resolved": [
      "192.168.1.20 203.0.113.10=1", "fd00:1::20 2001:db8:10::10=7",
      "203.0.113.11=2"]})
    (a, b, c) = seed["resolved"]
    assert a == ((4, 0xC0A80114), 4, 0xCB00710A, 1)
    assert b[0][0] == 6 and b[1] == 6 and b[3] == 7
    assert c[0] is None and c[3] == 2

  @pytest.mark.parametrize("text", [
    "192.168.1.20 203.0.113.10", "192.168.1.20 203.0.113.10=0",
    "a b c=1", "192.168.1.20 banana=1", "=1"])
  def test_a_malformed_answer_is_refused(self, text):
    with pytest.raises(ValueError):
      pkt.parse_dns_seed({"resolved": [text]})

  @pytest.mark.parametrize("path", _cases("held_answer_decides"),
                           ids=lambda p: p.stem)
  def test_an_interpreter_that_ignores_them_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(fwl_runner, "_seed_dns_tables",
                        lambda case, tables: tables)
    _red(path, "interpreter")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _cases("held_answer_decides"),
                           ids=lambda p: p.stem)
  def test_an_object_not_seeded_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(fwl_runner, "_build_dns_seed_map_init",
                        lambda program, case: {})
    _red(path, "bpf")
