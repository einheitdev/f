"""DNS-observed tables (`observe dns_responses into <t>`, `kind = dns`,
`kind = fqdn`): the entries, the parse model, the language, vacuity.

`tests/corpus/47_dns_observe` runs every case through the spec, the
interpreter and BPF_PROG_TEST_RUN: a response delivered to a pod (its
@tc_egress) teaches its answers' addresses, and the pod's own
connections (its @tc_ingress) are admitted by the class of the name it
asked for, until the answer's TTL, held between the table's `ttl_min`
and `ttl`, runs out (FWL_V04_SPEC.md § DNS-observed tables). This file
holds the name spellings and the trie's key layout (the same bytes
`tests/test_tables.cc` pins against fd's C++), the reference parse
(`fwl/fwl/dns_model.py`) against the builder, and planted defects --
in the interpreter and in the emitted C -- each of which must turn a
corpus case red in the oracle it was planted in.
"""

import struct
from pathlib import Path

import pytest

from fwl import analyzer, ast, cli, dns_model, emitter, interpreter
from fwl import parser, pkt, table_entries
from fwl import runner as fwl_runner

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = (Path(__file__).resolve().parent.parent / "corpus"
        / "47_dns_observe")
_CASES = sorted(_DIR.glob("*.pkt"))


def _cases(*names: str) -> list[Path]:
  out = [p for p in _CASES if p.stem.startswith(names)]
  assert len(out) >= len(names), (names, out)
  return out


def _source() -> str:
  return pkt.load(_cases("seq_an_answer_admits")[0]).source_fw


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _frame(builder: str) -> bytes:
  return pkt._build_from_spec(builder, None).raw


def _red(path, oracle, monkeypatch=None):
  """The case's statuses, asserting `oracle` failed and the other
  oracle still passed."""
  statuses = _statuses(fwl_runner.run_case(pkt.load(path)))
  other = "bpf" if oracle == "interpreter" else "interpreter"
  assert statuses[oracle] == "fail", (path.stem, statuses)
  if other == "interpreter" or statuses[other] != "skip":
    assert statuses[other] == "pass", (path.stem, statuses)


class TestTheNames:
  """`fqdn` entries: spelling, the trie's key, the most specific."""

  # Pinned in tests/test_tables.cc against fd's codec.
  @pytest.mark.parametrize("text,plen,data", [
    ("www.example.com=7", 128, b"moc.elpmaxe.www\x00"),
    ("*.example.com=8", 96, b"moc.elpmaxe."),
    ("*=9", 0, b""),
    ("A.B=1", 32, b"b.a\x00"),
  ])
  def test_the_key_layout(self, text, plen, data):
    e = table_entries.parse("fqdn", "ident", text)
    raw = table_entries.key_bytes("fqdn", e.key)
    assert len(raw) == 4 + ast.DNS_KEY_NAME_BYTES
    assert struct.unpack("=I", raw[:4])[0] == plen
    assert raw[4:4 + len(data)] == data
    assert not any(raw[4 + len(data):])

  @pytest.mark.parametrize("text,canonical", [
    ("WWW.Example.COM=7", "www.example.com=7"),
    ("www.example.com.=7", "www.example.com=7"),
    ("*.example.com=0x10", "*.example.com=16"),
    ("_sip._tcp.example.com=3", "_sip._tcp.example.com=3"),
    ("*=1", "*=1"),
  ])
  def test_canonical_spelling(self, text, canonical):
    e = table_entries.parse("fqdn", "ident", text)
    assert table_entries.text("fqdn", e) == canonical

  @pytest.mark.parametrize("text,match", [
    ("www.example.com", "no name class"),
    ("www.example.com=0", "what a miss reads"),
    ("www..example.com=1", "not a DNS name"),
    ("ww*w.example.com=1", "not a DNS name"),
    ("a." + "b" * 64 + ".com=1", "not a DNS name"),
    (".".join(["abcdefgh"] * 29) + "=1", "not a DNS name"),
  ])
  def test_refusals(self, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse("fqdn", "ident", text)

  def test_the_loader_knows_the_shape(self):
    table_entries.check_shape("www.example.com=7")
    table_entries.check_shape("*=7")
    with pytest.raises(ValueError):
      table_entries.check_shape("www..example.com=7")
    # A bare word is no entry of any table: a name has its class.
    with pytest.raises(ValueError):
      table_entries.check_shape("nope")

  @pytest.mark.parametrize("name,want", [
    ("www.example.com", 7),
    ("x.www.example.com", 8),
    ("example.com", 9),
    ("a.example.com", 8),
    ("b.a.example.com", 10),
    ("badexample.com", 9),
    ("example.org", 9),
  ])
  def test_the_most_specific_entry_classes_a_name(self, name, want):
    es = [table_entries.parse("fqdn", "ident", t) for t in (
      "www.example.com=7", "*.example.com=8", "*=9",
      "*.a.example.com=10")]
    assert table_entries.lookup("fqdn", es, name).value == want

  def test_the_trie_and_the_patterns_agree(self):
    # The longest stored prefix of the name's key is the entry the
    # patterns' meaning picks, over every pair of a few names.
    pats = ["www.example.com", "*.example.com", "*", "*.a.example.com",
            "example.com", "*.com", "a.example.com"]
    names = ["www.example.com", "a.example.com", "b.a.example.com",
             "example.com", "x.com", "org", "aexample.com"]
    es = [table_entries.Entry(p, i + 1) for i, p in enumerate(pats)]
    for name in names:
      key = name[::-1].encode() + b"\x00"
      best, best_plen = None, -1
      for e in es:
        plen, data = table_entries.fqdn_key_bytes(e.key)
        if key.startswith(data) and plen > best_plen:
          best, best_plen = e, plen
      assert table_entries.fqdn_match(es, name) == best, name

  def test_a_dns_table_takes_no_entries(self):
    with pytest.raises(table_entries.EntryError, match="learned"):
      table_entries.parse("dns", "ident", "192.0.2.1=7")


class TestTheModel:
  """`dns_model.parse` over frames the builder writes."""

  def test_a_response(self):
    r = dns_model.parse(_frame(
      'udp(src_ip="10.96.0.10", src_port=53, dns_name="WWW.Example.com",'
      ' dns_answers="A 192.0.2.10 300; AAAA 2001:db8::1 60;'
      ' CNAME x.example.net 5")'))
    assert r.name == "www.example.com"
    assert r.answers == (dns_model.Answer(4, 0xC000020A, 300),
                         dns_model.Answer(6, 0x20010DB8 << 96 | 1, 60))

  def test_over_ipv6(self):
    r = dns_model.parse(_frame(
      'udp6(src_port=53, dns_answers="A 192.0.2.10 300")'))
    assert r.answers[0].addr == 0xC000020A

  @pytest.mark.parametrize("extra", [
    "src_port=5353", "dns_qr=false", "dns_rcode=3", "dns_opcode=2",
    "dns_qdcount=0", "dns_qdcount=2", 'dns_answers=""',
  ])
  def test_what_is_not_learned_from(self, extra):
    text = 'udp(src_port=53, dns_answers="A 192.0.2.10 300", ' + extra + ")"
    if "src_port" in extra:
      text = text.replace("src_port=53, ", "")
    assert dns_model.parse(_frame(text)) is None

  def test_answers_past_the_cap_are_not_read(self):
    ans = "; ".join(f"A 192.0.2.{i} 9" for i in range(1, 12))
    r = dns_model.parse(_frame(
      f'udp(src_port=53, dns_answers="{ans}")'))
    assert len(r.answers) == ast.DNS_ANSWERS_MAX

  def test_a_cut_answer_keeps_the_ones_before(self):
    raw = _frame('udp(src_port=53, dns_answers="A 192.0.2.1 9; '
                 'A 192.0.2.2 9")')
    assert len(dns_model.parse(raw).answers) == 2
    assert len(dns_model.parse(raw[:-1]).answers) == 1
    assert dns_model.parse(raw[:60]) is None

  def test_a_vlan_tag_or_a_fragment_is_not_read(self):
    assert dns_model.parse(_frame(
      'udp(src_port=53, vlan_id=5, dns_answers="A 192.0.2.1 9")')) is None
    raw = bytearray(_frame('udp(src_port=53, dns_answers="A 1.2.3.4 9")'))
    raw[14 + 6] |= 0x20
    assert dns_model.parse(bytes(raw)) is None

  @pytest.mark.parametrize("ttl,want", [(0, 5), (60, 60), (86400, 300)])
  def test_the_ttl_is_held_between_the_bounds(self, ttl, want):
    assert dns_model.clamp_ttl(ttl, 5, 300) == want


class TestTheLanguage:
  """The tables, the action and the read, as compiled."""

  def test_the_manifest_rows(self):
    tables = cli._manifest_tables(_program(_source()))["tables"]
    dns, names = tables["resolved"], tables["names"]
    assert dns["kind"] == "dns" and dns["lifetime"] == "learned"
    assert dns["map"].startswith("fwl_dnl_") and dns["ttl"] == 300
    assert dns["ttl_min"] == 5 and dns["names"] == "names"
    assert dns["key"] == "endpoint"
    assert names["kind"] == "fqdn" and names["value"] == "ident"
    assert names["referenced"] and names["lifetime"] == "external"

  def test_the_learned_map_persists(self):
    persistent = emitter.persistent_map_names(_program(_source()))
    learned = emitter.MapNames().learned_map(
      next(t for t in _program(_source()).tables if t.name == "resolved"))
    assert learned in persistent

  def test_only_the_observing_object_parses(self):
    files = emitter.emit_bundle(_program(_source()))
    egress = files["pods.tc_egress.bpf.c"]
    ingress = files["pods.tc_ingress.bpf.c"]
    assert "_observe(ctx);" in egress and "_observe(" not in ingress
    # The names trie is the observing object's alone; the learned map
    # is both objects', one pin.
    assert "BPF_MAP_TYPE_LPM_TRIE" in egress
    assert "struct fwl_fqdn_key);" not in ingress
    assert "BPF_MAP_TYPE_LRU_HASH" in ingress and "_ident_v4(ctx," in ingress
    for text in (egress, ingress):
      # Nothing of the parse or a read's key on the stack.
      assert "} fwl_dns_scratch SEC" in text
      assert "struct fwl_dns_key k;" not in text.split("fwl_dns_scratch {")[0]

  def test_the_loops_are_bounded_and_not_unrolled(self):
    text = emitter._DNS_OBSERVE_TEMPLATE
    assert text.count("#pragma clang loop unroll(disable)") == 4
    assert text.count("for (") == 4

  def test_a_name_with_no_observe_is_a_warning_free_compile(self):
    assert _program(_source()).warnings == []

  def test_an_unread_dns_table_is_a_warning(self):
    text = _source().replace(
      "allow if ident(pkt.dst_ip, resolved) in [7]\n", "").replace(
      "allow if ident(pkt.dst_ip6, resolved) in [7]\n", "")
    warnings = [w.message for w in _program(text).warnings]
    assert any("'resolved' is remembered into but never matched" in w
               for w in warnings), warnings

  def test_two_dns_tables_get_two_maps(self):
    a = ast.TableDecl("a", "dns", 1, None, None, ttl_s=1)
    b = ast.TableDecl("b", "dns", 1, None, None, ttl_s=1)
    names = emitter.MapNames()
    assert names.learned_map(a) != names.learned_map(b)
    assert names.learned_map(a) != names.learned_table("a")
    assert len(names.learned_map(a)) <= 15


# Cases each part of the construct decides.
_LEARN = _cases("seq_an_answer_admits", "seq_every_answer",
                "seq_a_wildcard_admits", "seq_star_classes")
_EXPIRY = _cases("seq_an_answer_expires", "seq_a_short_ttl",
                 "seq_a_long_ttl", "seq_a_fresh_answer_renews")
_FLOOR = _cases("seq_a_short_ttl")
_CEILING = _cases("seq_a_long_ttl")
_WILDCARD = _cases("seq_a_wildcard_admits", "seq_the_exact_name_wins",
                   "seq_the_longest_wildcard_wins")
_WILDCARD_EDGE = _cases("seq_a_wildcard_does_not_admit_its_own",
                        "seq_a_wildcard_does_not_admit_a_longer")
_PORT = _cases("seq_a_response_from_another_port")
_CAP = _cases("seq_answers_past_the_eighth")
_CASE = _cases("seq_a_name_is_case_folded")
_V6 = _cases("seq_an_aaaa_answer", "seq_an_answer_over_ipv6")
_DOT = _cases("seq_a_label_with_a_dot")
_QR = _cases("seq_a_query_is_not", "seq_an_error_response",
             "seq_another_opcode", "seq_two_questions")
_CUT = _cases("seq_a_truncated_answer", "seq_more_answers_counted")
_OWNER = _cases("seq_an_uncompressed_owner", "seq_a_cname_chain")


class _Bounds:
  """`ast` as the model reads it, with some of its constants moved."""

  def __init__(self, **moved):
    self.moved = moved

  def __getattr__(self, name):
    if name in self.moved:
      return self.moved[name]
    return getattr(ast, name)


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 50
    assert len(_cases("seq_")) >= 38
    assert len(_cases("fail_")) >= 13

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_an_interpreter_that_learns_nothing_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_observe_dns", lambda r, p, c: None)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _EXPIRY, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_expires_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      interpreter.DnsLearned, "read",
      lambda self, f, a, c=None: self.entries.get((c, f, a), (0,))[0])
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _FLOOR + _CEILING, ids=lambda p: p.stem)
  def test_an_interpreter_that_believes_every_ttl_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(dns_model, "clamp_ttl", lambda t, lo, hi: t)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _WILDCARD, ids=lambda p: p.stem)
  def test_an_interpreter_without_wildcards_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(
      table_entries, "fqdn_match",
      lambda es, name: next((e for e in es if e.key == name), None))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _WILDCARD_EDGE, ids=lambda p: p.stem)
  def test_an_interpreter_matching_by_suffix_goes_red(
      self, monkeypatch, path):
    def loose(es, name):
      return next((e for e in es if name.endswith(e.key.lstrip("*."))),
                  None)
    monkeypatch.setattr(table_entries, "fqdn_match", loose)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _PORT, ids=lambda p: p.stem)
  def test_an_interpreter_trusting_another_port_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(dns_model, "ast", _Bounds(DNS_PORT=5353))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _CAP, ids=lambda p: p.stem)
  def test_an_interpreter_reading_every_answer_goes_red(
      self, monkeypatch, path):
    monkeypatch.setattr(dns_model, "ast", _Bounds(DNS_ANSWERS_MAX=64))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _CASE, ids=lambda p: p.stem)
  def test_an_interpreter_that_keeps_case_goes_red(
      self, monkeypatch, path):
    real = dns_model._question_name

    def keeps(frame, qoff):
      got = real(frame, qoff)
      if got is None:
        return None
      raw = frame[qoff:qoff + got[1]]
      labels, i = [], 0
      while raw[i]:
        labels.append(raw[i + 1:i + 1 + raw[i]].decode())
        i += 1 + raw[i]
      return ".".join(labels), got[1]
    monkeypatch.setattr(dns_model, "_question_name", keeps)
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _V6, ids=lambda p: p.stem)
  def test_an_interpreter_keyed_by_address_alone_goes_red(
      self, monkeypatch, path):
    # The family out of the key: an IPv6 answer read back for an IPv4
    # address, or none at all.
    real = interpreter.DnsLearned.learn
    monkeypatch.setattr(
      interpreter.DnsLearned, "learn",
      lambda self, f, a, i, t, c=None: real(self, 4, a, i, t, c))
    _red(path, "interpreter")

  @pytest.mark.parametrize("path", _DOT, ids=lambda p: p.stem)
  def test_an_interpreter_reading_a_dot_as_a_label_goes_red(
      self, monkeypatch, path):
    real = dns_model._question_name

    def splits(frame, qoff):
      raw = frame[qoff:]
      labels, i = [], 0
      while i < len(raw) and raw[i] and raw[i] < 64:
        labels.append(raw[i + 1:i + 1 + raw[i]].decode().lower())
        i += 1 + raw[i]
      if i >= len(raw) or raw[i]:
        return real(frame, qoff)
      return ".".join(labels), i + 1
    monkeypatch.setattr(dns_model, "_question_name", splits)
    _red(path, "interpreter")

  # The emitted program.

  @staticmethod
  def _cut(monkeypatch, old: str, new: str) -> None:
    text = emitter._DNS_OBSERVE_TEMPLATE
    assert text.count(old) == 1, old
    monkeypatch.setattr(emitter, "_DNS_OBSERVE_TEMPLATE",
                        text.replace(old, new))

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _LEARN, ids=lambda p: p.stem)
  def test_an_object_that_never_observes_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch,
              "  if (!s) return;\n  __u32 l4, dns, len, n, an, i;\n",
              "  return;\n  __u32 l4, dns, len, n, an, i;\n")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _PORT, ids=lambda p: p.stem)
  def test_an_object_ignoring_the_port_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch,
              "  if (s->rec[0] != 0 || s->rec[1] != {port}) return;\n", "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _QR, ids=lambda p: p.stem)
  def test_an_object_reading_any_message_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch,
              "  if ((s->rec[2] & 0xf8) != 0x80 || (s->rec[3] & 0x0f)) "
              "return;\n  if (s->rec[4] != 0 || s->rec[5] != 1) return;\n",
              "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _FLOOR, ids=lambda p: p.stem)
  def test_an_object_without_the_floor_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch, "      if (ttl < {ttl_min}) ttl = {ttl_min};\n",
              "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CEILING, ids=lambda p: p.stem)
  def test_an_object_without_the_ceiling_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch, "      if (ttl > {ttl_max}) ttl = {ttl_max};\n",
              "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _EXPIRY, ids=lambda p: p.stem)
  def test_an_object_that_never_expires_goes_red(self, monkeypatch, path):
    text = emitter._DNS_TABLE_TEMPLATE
    old = "  if (!v || bpf_ktime_get_ns() >= v->expires)\n"
    assert text.count(old) == 1
    monkeypatch.setattr(emitter, "_DNS_TABLE_TEMPLATE",
                        text.replace(old, "  if (!v)\n"))
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CAP, ids=lambda p: p.stem)
  def test_an_object_reading_every_answer_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch, "  if (an > {answers_max}) an = {answers_max};\n"
              "#pragma clang loop unroll(disable)\n"
              "  for (i = 0; i < {answers_max}; i++) {{\n",
              "#pragma clang loop unroll(disable)\n"
              "  for (i = 0; i < 16; i++) {{\n")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CASE, ids=lambda p: p.stem)
  def test_an_object_that_keeps_case_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch, "      if (c >= 'A' && c <= 'Z') c += 32;\n", "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _DOT, ids=lambda p: p.stem)
  def test_an_object_reading_a_dot_as_a_label_goes_red(
      self, monkeypatch, path):
    self._cut(monkeypatch, "      if (c == '.' || c == 0) return;\n", "")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  def test_an_object_ending_the_name_in_a_dot_goes_red(self, monkeypatch):
    # The key's end written as a label boundary: example.com reads as
    # a name under itself, and *.example.com covers it.
    self._cut(monkeypatch, "  s->q.name[(n - 1) & 0xff] = 0;\n",
              "  s->q.name[(n - 1) & 0xff] = '.';\n")
    _red(_cases("seq_a_wildcard_does_not_admit_its_own")[0], "bpf")

  @_SKIP_NO_BPF
  def test_a_wildcard_seed_without_its_dot_goes_red(self, monkeypatch):
    # fd's wildcard without the label boundary: *.example.com would
    # cover badexample.com.
    real = table_entries.key_bytes

    def dotless(kind, key):
      if kind == "fqdn" and key.startswith("*."):
        plen, data = table_entries.fqdn_key_bytes(key)
        return struct.pack("=I", plen - 8) + data[:-1].ljust(
          ast.DNS_KEY_NAME_BYTES, b"\x00")
      return real(kind, key)
    monkeypatch.setattr(table_entries, "key_bytes", dotless)
    _red(_cases("seq_a_wildcard_does_not_admit_a_longer")[0], "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _V6, ids=lambda p: p.stem)
  def test_an_object_without_aaaa_goes_red(self, monkeypatch, path):
    self._cut(monkeypatch, "                       (type == 28 && rdlen == "
              "16))) {{\n", "                       (type == 2828))) {{\n")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _CUT + _OWNER, ids=lambda p: p.stem)
  def test_an_object_that_skips_owners_wrong_goes_red(
      self, monkeypatch, path):
    # A pointer read as one byte, a label as the root: every answer
    # after the first lands off its record.
    self._cut(monkeypatch, "        s->off = at + 2;\n",
              "        s->off = at + 1;\n")
    self._cut(monkeypatch, "      s->off = at + 1 + b;\n",
              "      s->off = at + 1;\n      done = 1;\n      break;\n")
    _red(path, "bpf")

  @_SKIP_NO_BPF
  @pytest.mark.parametrize(
    "path", _cases("seq_an_answer_admits", "seq_every_answer",
                   "seq_a_wildcard_admits"), ids=lambda p: p.stem)
  def test_a_seed_written_forwards_goes_red(self, monkeypatch, path):
    # fd's names in another layout than the program's: not reversed.
    real = table_entries.key_bytes

    def forwards(kind, key):
      if kind != "fqdn" or key == "*":
        return real(kind, key)
      plen, data = table_entries.fqdn_key_bytes(key)
      return struct.pack("=I", plen) + data[::-1].ljust(
        ast.DNS_KEY_NAME_BYTES, b"\x00")
    monkeypatch.setattr(table_entries, "key_bytes", forwards)
    _red(path, "bpf")
