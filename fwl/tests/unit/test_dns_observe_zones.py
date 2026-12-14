"""DNS-observed tables on a gateway: `observe dns_responses` in an @xdp
block, keyed by the client's address (FWL_V04_SPEC.md § DNS-observed
tables, "On a gateway").

`tests/corpus/64_dns_observe_zones` runs every case through the spec,
the interpreter and BPF_PROG_TEST_RUN, each sequence crossing a
gateway's two zones: a client's query out of the LAN zone, the
response into the WAN zone's @xdp (which learns it for the client it
is addressed to, after the NAT's reverse translation), and the client's
next connection out of the LAN zone, decided by what that client, and
no other, resolved. This file holds the language's keying, the
manifest and the objects, and planted defects -- in the interpreter
and in the emitted C -- each of which must turn a corpus case red in
the oracle it was planted in.
"""

from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, emitter, interpreter, parser, pkt
from fwl import runner as fwl_runner

from .test_dns_observe import _red
from .test_services import _SKIP_NO_BPF

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "64_dns_observe_zones")
_CASES = sorted(_DIR.glob("*.pkt"))


def _cases(*names: str) -> list[Path]:
  out = [p for p in _CASES if p.stem.startswith(names)]
  assert len(out) >= len(names), (names, out)
  return out


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _source() -> str:
  return pkt.load(_cases("seq_two_clients")[0]).source_fw


class TestTheLanguage:
  """The keying, the manifest and the objects."""

  def test_an_xdp_observe_keys_its_table_by_client(self):
    program = _program(_source())
    decl = next(t for t in program.tables if t.name == "resolved")
    assert decl.dns_key == ast.DNS_KEY_CLIENT
    refs = [r for r in analyzer.table_refs(program)
            if r.resolved == "resolved"]
    assert refs and all(r.dns_client for r in refs)

  def test_a_tc_egress_observe_keys_its_table_by_endpoint(self):
    text = pkt.load(
      Path(__file__).resolve().parent.parent / "corpus" / "47_dns_observe"
      / "seq_an_answer_admits_its_address_and_no_other.pkt").source_fw
    program = _program(text)
    decl = next(t for t in program.tables if t.name == "resolved")
    assert decl.dns_key == ast.DNS_KEY_ENDPOINT
    assert not any(r.dns_client for r in analyzer.table_refs(program))

  def test_the_manifest_row(self):
    dns = cli._manifest_tables(_program(_source()))["tables"]["resolved"]
    assert dns["key"] == "client" and dns["map"].startswith("fwl_dnc_")
    assert dns["lifetime"] == "learned" and dns["ttl"] == 300

  def test_the_learned_map_is_shared_and_persists(self):
    program = _program(_source())
    decl = next(t for t in program.tables if t.name == "resolved")
    learned = emitter.MapNames().learned_map(decl)
    assert learned in emitter.persistent_map_names(program)
    kind = emitter._map_kind(learned)
    assert kind.scope == emitter.MapScope.SHARED
    assert kind.lifetime == emitter.MapLifetime.LEARNED

  def test_the_two_keys_are_two_maps(self):
    a = ast.TableDecl("a", "dns", 1, None, None, ttl_s=1,
                      dns_key=ast.DNS_KEY_ENDPOINT)
    c = ast.TableDecl("a", "dns", 1, None, None, ttl_s=1,
                      dns_key=ast.DNS_KEY_CLIENT)
    names = emitter.MapNames()
    assert names.learned_map(a).startswith("fwl_dnl_")
    assert names.learned_map(c).startswith("fwl_dnc_")
    assert len(names.learned_map(c)) <= 15

  def test_the_objects(self):
    files = emitter.emit_bundle(_program(_source()))
    wan, lan = files["wan.bpf.c"], files["lan.bpf.c"]
    # The WAN zone observes, through the xdp_md; the LAN zone reads,
    # asking with the packet's other address as the client.
    assert "_observe(struct xdp_md *ctx)" in wan
    assert "bpf_xdp_load_bytes(ctx, 30, s->c.client, 4)" in wan
    assert "_observe(" not in lan
    assert "_ident_v4(src_ip, dst_ip)" in lan
    assert ("_ident_v6(src_ip6_hi, src_ip6_lo, dst_ip6_hi, dst_ip6_lo)"
            in lan)
    for text in (wan, lan):
      assert "struct fwl_dnc_key);" in text
      assert "fwl_ctx_ifindex" not in text

  def test_a_read_of_the_source_asks_for_the_destination(self):
    path = _cases("seq_a_read_of_the_source")[0]
    files = emitter.emit_bundle(_program(pkt.load(path).source_fw))
    assert "_ident_v4(dst_ip, src_ip)" in files["wan.bpf.c"]

  def test_the_endpoint_observe_is_unchanged(self):
    shape = emitter._dns_observe_shape(False)
    assert shape["load"] == "bpf_skb_load_bytes"
    assert shape["client_v4"] == "" and shape["key"] == "k"

  def test_a_compile_report_line_names_the_keying(self):
    lines = analyzer.dns_report(_program(_source()))
    assert len(lines) == 1, lines
    assert "zone 'wan'" in lines[0] and "client" in lines[0]
    assert "'resolved'" in lines[0] and "read in zone 'lan'" in lines[0]

  def test_an_sni_allow_list_beside_an_observe_is_not_warned(self):
    text = _sub(_source(), [
      ("allow if conntrack(pkt).state in [established, related]\n"
       "drop if ident(pkt.dst_ip, resolved) == 1",
       "allow if conntrack(pkt).state in [established, related] and "
       "not l7\ndrop if ident(pkt.dst_ip, resolved) == 1"),
      ("allow\n\n@xdp(wan)",
       "allow if pkt.dst_port == 443 and tls.sni == \"www.ok.example\"\n"
       "drop\n\n@xdp(wan)")])
    warnings = [w.message for w in _program(text).warnings]
    assert not any("no DNS fallback" in w for w in warnings), warnings
    start = text.index("table resolved {")
    bare = text[:start] + text[text.index("}\n", start) + 2:]
    bare = "\n".join(line for line in bare.split("\n")
                     if "resolved" not in line)
    warnings = [w.message for w in _program(bare).warnings]
    assert any("no DNS fallback" in w for w in warnings), warnings


def _sub(text: str, pairs) -> str:
  """`text` with each (old, new) replaced once, each required."""
  for old, new in pairs:
    assert text.count(old) == 1, old
    text = text.replace(old, new)
  return text


# Cases each part of the construct decides.
_PER_CLIENT = _cases("seq_a_clients_answer", "seq_two_clients")
_MASQ = _cases("seq_a_masqueraded")
_READ_SRC = _cases("seq_a_read_of_the_source")
_V6 = _cases("seq_an_aaaa_answer_over_ipv6")
_LEARN = _cases("seq_a_clients_answer", "seq_an_answer_expires",
                "seq_a_cname_chain")


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_cases("seq_")) >= 10
    assert len(_cases("fail_")) >= 4

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _PER_CLIENT, ids=lambda p: p.stem)
  def test_an_interpreter_keyed_by_address_alone_goes_red(
      self, monkeypatch, path):
    real_learn = interpreter.DnsLearned.learn
    real_read = interpreter.DnsLearned.read
    monkeypatch.setattr(
      interpreter.DnsLearned, "learn",
      lambda self, f, a, i, t, c=None: real_learn(self, f, a, i, t, None))
    monkeypatch.setattr(
      interpreter.DnsLearned, "read",
      lambda self, f, a, c=None: real_read(self, f, a, None))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _MASQ, ids=lambda p: p.stem)
  def test_an_interpreter_learning_before_the_reverse_nat_goes_red(
      self, monkeypatch, path):
    def as_arrived(packet, ctx, family):
      key = "dst_ip" if family == 4 else "dst_ip6"
      return (family, interpreter._ipv4_to_int(packet[key]))
    monkeypatch.setattr(interpreter, "_dns_client", as_arrived)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _PER_CLIENT + _READ_SRC,
                           ids=lambda p: p.stem)
  def test_an_interpreter_asking_with_the_field_itself_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter, "_OTHER_ADDRESS",
      {k: k for k in interpreter._OTHER_ADDRESS})
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_an_interpreter_that_learns_nothing_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_observe_dns", lambda r, p, c: None)
    _red(path, "interpreter")

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _PER_CLIENT + _MASQ,
                           ids=lambda p: p.stem)
  def test_an_object_keyed_by_the_source_goes_red(self, monkeypatch, path):
    # The response's source (the resolver) as the client: every client
    # reads a miss.
    monkeypatch.setattr(
      emitter, "_DNS_OBSERVE_CLIENT_V4",
      emitter._DNS_OBSERVE_CLIENT_V4.replace("ctx, 30,", "ctx, 26,"))
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _V6, ids=lambda p: p.stem)
  def test_an_object_keyed_by_the_ipv6_source_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      emitter, "_DNS_OBSERVE_CLIENT_V6",
      emitter._DNS_OBSERVE_CLIENT_V6.replace("ctx, 38,", "ctx, 22,"))
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _PER_CLIENT + _READ_SRC,
                           ids=lambda p: p.stem)
  def test_an_object_asking_with_the_field_itself_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(emitter, "_DNS_CLIENT_OF",
                        {k: k for k in emitter._DNS_CLIENT_OF})
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_an_object_that_never_observes_goes_red(self, monkeypatch, path):
    text = emitter._DNS_OBSERVE_TEMPLATE
    old = "  if (!s) return;\n  __u32 l4, dns, len, n, an, i;\n"
    assert text.count(old) == 1
    monkeypatch.setattr(emitter, "_DNS_OBSERVE_TEMPLATE", text.replace(
      old, "  return;\n  __u32 l4, dns, len, n, an, i;\n"))
    _red(path, "bpf")
