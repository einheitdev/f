"""Affinity timeouts (`affinity = <table>` on a frontend table): the
tables, the language, the model, byte-identity without them, the two
paths agreeing, and vacuity.

`tests/corpus/41_affinity` runs every `.pkt` case through the spec, the
interpreter and BPF_PROG_TEST_RUN, and every `.sock` case through the
kernel's socket programs and the socket model. A frontend marked
`+affinity` whose number has an entry in its table's affinity table
keeps each client on the backend it was given while the client keeps
sending; once the client has been silent for longer than the entry's
seconds its next flow is chosen again, one generation on. This file
holds the entry spelling and key layout (the bytes
`tests/test_tables.cc` pins against fd's C++), what the language
refuses, that a policy naming no affinity table compiles to exactly
what it did before, the selection's properties, that a node socket and
a pod packet from one client are given one backend, and plants defects
-- in the interpreter, the socket model and the emitted C -- each of
which must turn a case red in the oracle it was planted in.
"""

import ipaddress
import random
from pathlib import Path

import pytest

from fwl import analyzer, ast, bpf_runner, cli, emitter, interpreter
from fwl import parser, pkt
from fwl import runner as fwl_runner
from fwl import service_lb, socklb, table_entries
from fwl.errors import FwlException

from .test_services import _SKIP_NO_BPF, _statuses

_DIR = Path(__file__).resolve().parent.parent / "corpus" / "41_affinity"
_CASES = sorted(_DIR.glob("*.pkt"))
_SOCK = sorted(_DIR.glob("*.sock"))

_TABLES = """\
table services {
  kind = service
  max = 64
  backends = svc_backends
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
"""

_PLAIN = _TABLES + """
endpoints pods { services = services sockets = host }
@tc_ingress(pods)
allow
"""

_AFF = """
table svc_affinity {
  kind = affinity
  max = 64
  source = "/var/lib/f/tables/svc_affinity.txt"
  writable = true
}
"""

_WITH = _TABLES.replace(
  "  backends = svc_backends\n",
  "  backends = svc_backends\n  affinity = svc_affinity\n") + _AFF + """
endpoints pods { services = services sockets = host }
@tc_ingress(pods)
allow
"""

_V6 = """
table services6 {
  kind = service6
  max = 64
  backends = svc_backends6
  affinity = svc_affinity
  source = "/var/lib/f/tables/services6.txt"
  writable = true
}
table svc_backends6 {
  kind = backend6
  max = 256
  source = "/var/lib/f/tables/svc_backends6.txt"
  writable = true
}
"""

_WITH6 = _TABLES.replace(
  "  backends = svc_backends\n",
  "  backends = svc_backends\n  affinity = svc_affinity\n") + _AFF + _V6 + """
endpoints pods { services = services services6 = services6 sockets = host }
@tc_ingress(pods)
allow
"""


def _program(text: str):
  return analyzer.analyze(parser.parse(text))


def _cases(*names: str) -> list[Path]:
  return [p for p in _CASES if p.stem.startswith(names)]


def _run(path: Path) -> dict:
  return _statuses(fwl_runner.run_case(pkt.load(path)))


# Cases a stateless hash gets wrong: a remembered backend kept, or one
# chosen at a later generation.
_STATEFUL = _cases(
  "pass_client_within", "pass_client_past", "pass_generation_counts",
  "pass_udp_client_within", "pass_nodeport_client_within",
  "pass_lb_client_past", "pass_origins_timeout",
  "pass_a_packet_past", "pass_v6_client_within", "pass_v6_client_past",
  "seq_sticky", "seq_a_timeout_written", "seq_each_service",
  "seq_v6_sticky")
# Cases whose client is past its timeout.
_EXPIRED = _cases(
  "pass_client_past", "pass_generation_counts", "pass_lb_client_past",
  "pass_a_packet_past", "pass_v6_client_past", "seq_sticky",
  "seq_a_timeout_written", "seq_each_service", "seq_v6_sticky")
# Cases that turn on a client being refreshed by its traffic.
_REFRESHED = _cases("seq_a_client_that_keeps_sending",
                    "seq_each_new_flow_keeps",
                    "seq_v6_a_client_that_keeps_sending")
# Cases whose remembered backend has left.
_LEFT = _cases("pass_remembered_backend_that_left",
               "pass_v6_remembered_backend_that_left",
               "seq_a_removed_backend")


class TestTheTables:
  """`affinity` entries."""

  def test_an_entry(self):
    e = table_entries.parse("affinity", "seconds", "7=10800")
    assert e.key == 7 and e.value == 10800
    assert table_entries.text("affinity", e) == "7=10800"
    # Pinned in tests/test_tables.cc (AffinityKeyLayout).
    assert table_entries.key_bytes("affinity", 7) == (7).to_bytes(
      4, "little")
    assert table_entries.value_bytes(e) == (10800).to_bytes(4, "little")
    assert table_entries.parse_key("affinity", "7") == 7

  def test_a_line_of_the_file(self):
    e = table_entries.parse("affinity", "seconds", "7 30")
    assert (e.key, e.value) == (7, 30)

  @pytest.mark.parametrize("text,match", [
    ("7", "no timeout"),
    ("0=30", "names no service"),
    ("16777216=30", "outside"),
    ("7=0", "0 seconds"),
    ("7=86401", "outside"),
    ("7=ten", "not a timeout"),
  ])
  def test_refusals(self, text, match):
    with pytest.raises(table_entries.EntryError, match=match):
      table_entries.parse("affinity", "seconds", text)

  def test_the_longest_timeout_is_a_day(self):
    e = table_entries.parse("affinity", "seconds", "7=86400")
    assert e.value == service_lb.AFFINITY_MAX_S == 86400


class TestTheLanguage:
  """`affinity = <table>` on a frontend table."""

  def test_the_table_is_bound_and_read(self):
    program = _program(_WITH)
    e = program.endpoints[0]
    assert e.affinity.resolved == "svc_affinity"
    names = {r.resolved for r in analyzer.table_refs(program)}
    assert "svc_affinity" in names
    # Read by the zone, so not reported as declared and unused.
    assert not any("svc_affinity" in w.message for w in program.warnings)

  def test_one_table_serves_both_families(self):
    e = _program(_WITH6).endpoints[0]
    assert e.affinity.resolved == e.affinity6.resolved == "svc_affinity"

  def test_the_manifest_has_the_table(self):
    rows = cli._manifest_tables(_program(_WITH))["tables"]
    row = rows["svc_affinity"]
    assert row["kind"] == "affinity" and row["value"] == "seconds"
    assert row["referenced"] and row["writable"]

  def test_an_affinity_table_is_named_by_kind(self):
    assert ast.TABLE_AFFINITY_KINDS == {"service": "affinity",
                                        "service6": "affinity"}
    assert "affinity" in ast.TABLE_SERVICE_KINDS

  def test_no_affinity_table_emits_what_it_always_did(self):
    text = "\n".join(emitter.emit_bundle(_program(_PLAIN)).values())
    # The clock is read (each reverse entry's lifetime), but no
    # affinity state is.
    for word in ("fwl_svc_aff", "fwl_svc_choose", "__u32 front"):
      assert word not in text, word
    assert "fwl_svc_select(&f, number, affinity, &be)" in text

  def test_the_maps_the_choice_and_the_refresh(self):
    files = emitter.emit_bundle(_program(_WITH))
    ingress = files["pods.tc_ingress.bpf.c"]
    assert "} fwl_svc_aff SEC" in ingress
    assert "fwl_svc_choose(&f, front, number, affinity, &be)" in ingress
    assert "if (affinity) fwl_svc_aff_touch(" in ingress
    sock = files["fwl_sock.bpf.c"]
    assert "fwl_svc_choose(&f, number, number, affinity, &be)" in sock
    assert "fwl_svc_aff_touch(tf.saddr" in sock
    # The state is one map for every object, pinned by one name.
    decls = {n: t[t.index("struct fwl_svc_aff_key"):
                  t.index("} fwl_svc_aff SEC")]
             for n, t in files.items() if "} fwl_svc_aff SEC" in t}
    assert len(decls) == 3 and len(set(decls.values())) == 1

  def test_a_shared_table_is_declared_once_per_object(self):
    for name, text in emitter.emit_bundle(_program(_WITH6)).items():
      if not name.endswith(".c"):
        continue
      assert text.count("} fwl_tbl_2 SEC") <= 1, name
      if "fwl_svc6_choose" in text:
        assert "} fwl_svc6_aff SEC" in text

  def test_one_family_alone_compiles(self):
    # Only the IPv6 frontend table, or only the IPv4 one, names the
    # affinity table: each object still has every helper it calls.
    v6_only = _WITH6.replace(
      "  backends = svc_backends\n  affinity = svc_affinity\n",
      "  backends = svc_backends\n")
    v4_only = _WITH6.replace(
      "  backends = svc_backends6\n  affinity = svc_affinity\n",
      "  backends = svc_backends6\n")
    for text, state in ((v6_only, "fwl_svc6_aff"), (v4_only, "fwl_svc_aff")):
      program = _program(text)
      files = emitter.emit_bundle(program)
      files["fwl_sock.bpf.c"] = emitter.emit_socket_object(program)
      for name, c in files.items():
        if name.endswith(".c"):
          bpf_runner.check_compiles(c)
      assert set(emitter.persistent_map_names(program)) & {
        "fwl_svc_aff", "fwl_svc6_aff"} == {state}

  def test_affinity_state_survives_a_reload(self):
    # FLOW: kept across a reload and an fd restart, as the flows are.
    persistent = set(emitter.persistent_map_names(_program(_WITH6)))
    assert {"fwl_svc_aff", "fwl_svc6_aff"} <= persistent
    # Only where a frontend table names an affinity table.
    plain = set(emitter.persistent_map_names(_program(_PLAIN)))
    assert not {"fwl_svc_aff", "fwl_svc6_aff"} & plain
    assert "fwl_svc6_aff" not in set(
      emitter.persistent_map_names(_program(_WITH)))
    kinds = {k.base: k.lifetime for k in emitter._MAP_KINDS}
    assert kinds["fwl_svc_aff"] == emitter.MapLifetime.FLOW
    assert kinds["fwl_svc6_aff"] == emitter.MapLifetime.FLOW

  def test_an_affinity_table_cannot_be_read_by_a_rule(self):
    with pytest.raises(FwlException, match="kind = affinity"):
      _program(_WITH.replace(
        "@tc_ingress(pods)\nallow",
        "@tc_ingress(pods)\ndrop if pkt.src_ip in svc_affinity\nallow"))


def _ip(text: str) -> int:
  return int(ipaddress.IPv4Address(text))


class TestTheModel:
  """`service_lb.affine_select`, the one definition every oracle uses."""

  def _backends(self, rng, n):
    return {service_lb.Backend(_ip("10.244.0.0") + rng.randrange(1, 4000),
                               8080) for _ in range(n)}

  def test_a_first_choice_is_the_stateless_hash(self):
    rng = random.Random(1)
    for _ in range(50):
      bs = self._backends(rng, rng.randrange(1, 8))
      table = service_lb.population(bs, 1021)
      src, dst = rng.getrandbits(32), rng.getrandbits(32)
      aff: dict = {}
      got = service_lb.affine_select(aff, 7, src, 30, table, bs, dst, 80, 6)
      assert got == service_lb.select(table, src, dst, 0, 80, 6, True)
      assert aff[(7, src)].gen == 0

  def test_within_the_timeout_the_client_stays_after_the_table_moves(self):
    rng = random.Random(2)
    for _ in range(50):
      bs = self._backends(rng, 4)
      src, dst = rng.getrandbits(32), rng.getrandbits(32)
      aff: dict = {}
      first = service_lb.affine_select(
        aff, 7, src, 30, service_lb.population(bs, 1021), bs, dst, 80, 6)
      # A backend added: the hash may now prefer it; the client may not.
      grown = bs | self._backends(rng, 3)
      service_lb.age_affinity(aff, 29)
      again = service_lb.affine_select(
        aff, 7, src, 30, service_lb.population(grown, 1021), grown, dst,
        80, 6)
      assert again == first
      assert aff[(7, src)].age == 0

  def test_past_the_timeout_the_next_generation_chooses(self):
    rng = random.Random(3)
    for _ in range(50):
      bs = self._backends(rng, 5)
      table = service_lb.population(bs, 1021)
      src, dst = rng.getrandbits(32), rng.getrandbits(32)
      gen = rng.randrange(0, 0x10000)
      be = sorted(bs)[0]
      aff = {(7, src): service_lb.Affine(be.ip, be.port, gen, 31.0)}
      got = service_lb.affine_select(aff, 7, src, 30, table, bs, dst, 80, 6)
      nxt = (gen + 1) & 0xFFFF
      assert got == service_lb.select(table, src, dst, nxt, 80, 6, False)
      assert aff[(7, src)].gen == nxt

  def test_over_generations_every_backend_is_reached(self):
    # "May change after the timeout" is not vacuous: a client that keeps
    # expiring is spread over the backends.
    bs = {service_lb.Backend(_ip(f"10.244.0.{i}"), 80) for i in range(20, 23)}
    table = service_lb.population(bs, 1021)
    aff: dict = {}
    seen = set()
    for _ in range(30):
      seen.add(service_lb.affine_select(aff, 7, 5, 10, table, bs, 9, 80, 6))
      service_lb.age_affinity(aff, 11)
    assert seen == bs

  def test_a_backend_that_left_is_never_kept(self):
    rng = random.Random(4)
    for _ in range(50):
      bs = self._backends(rng, 4)
      gone = sorted(bs)[rng.randrange(4)]
      left = bs - {gone}
      table = service_lb.population(left, 1021)
      src, dst = rng.getrandbits(32), rng.getrandbits(32)
      gen = rng.randrange(5)
      aff = {(7, src): service_lb.Affine(gone.ip, gone.port, gen, 1.0)}
      got = service_lb.affine_select(aff, 7, src, 30, table, left, dst, 80,
                                     6)
      assert got in left
      assert got == service_lb.select(table, src, dst, gen, 80, 6, False)

  def test_no_backend_leaves_the_entry(self):
    aff = {(7, 5): service_lb.Affine(1, 80, 3, 100.0)}
    assert service_lb.affine_select(aff, 7, 5, 30, [], set(), 9, 80, 6) is None
    assert aff[(7, 5)].gen == 3

  def test_the_map_layout_round_trips(self):
    now = 10**15
    for client, ip in ((_ip("10.0.0.1"), _ip("10.244.0.20")),
                       (ipaddress.IPv6Address("fd00::1"),
                        ipaddress.IPv6Address("fd00:244::20"))):
      a = service_lb.Affine(ip, 8080, 9, 12.5)
      k = service_lb.aff_key_bytes(7, client)
      v = service_lb.aff_value_bytes(a, now)
      assert len(k) == (20 if isinstance(client, ipaddress.IPv6Address)
                        else 8)
      assert len(v) == (32 if isinstance(client, ipaddress.IPv6Address)
                        else 16)
      # `seen` first, host order: what bpf_runner.age_map moves.
      assert int.from_bytes(v[:8], "little") == now - 12_500_000_000
      key, back = service_lb.aff_from_bytes(k, v, now)
      assert key == (7, client)
      assert (back.ip, back.port, back.gen, back.age) == (ip, 8080, 9, 12.5)


class TestTheCorpusIsNotVacuous:
  """Plant each defect in one oracle, require that oracle to go red."""

  def test_there_are_enough_cases(self):
    assert len(_CASES) >= 30
    assert len(_SOCK) >= 5
    assert len(_STATEFUL) >= 12
    assert len(_EXPIRED) >= 8
    assert len(_REFRESHED) == 3
    assert len(_LEFT) == 3
    assert len(_cases("fail_")) >= 7
    assert len(_cases("pass_v6_", "seq_v6_")) >= 6

  @pytest.mark.parametrize("path", _CASES, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    result = fwl_runner.run_case(pkt.load(path))
    assert result.passed, [(o.name, o.status, o.detail)
                           for o in result.oracles]

  # The interpreter.

  @pytest.mark.parametrize("path", _STATEFUL, ids=lambda p: p.stem)
  def test_an_interpreter_without_state_goes_red(self, monkeypatch, path):
    monkeypatch.setattr(interpreter, "_svc_timeout",
                        lambda td, ref, front: None)
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _EXPIRED, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_expires_goes_red(self, monkeypatch,
                                                      path):
    real = service_lb.affine_select

    def forever(aff, number, client, timeout, *rest):
      return real(aff, number, client, 10**9, *rest)
    monkeypatch.setattr(service_lb, "affine_select", forever)
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _EXPIRED, ids=lambda p: p.stem)
  def test_an_interpreter_keeping_the_generation_goes_red(self,
                                                          monkeypatch,
                                                          path):
    real = service_lb.affine_select

    def same_gen(aff, number, client, timeout, *rest):
      ent = aff.get((number, client))
      if ent is not None and ent.age > timeout:
        ent.gen = (ent.gen - 1) & 0xFFFF
      return real(aff, number, client, timeout, *rest)
    monkeypatch.setattr(service_lb, "affine_select", same_gen)
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _REFRESHED, ids=lambda p: p.stem)
  def test_an_interpreter_that_never_refreshes_goes_red(self, monkeypatch,
                                                        path):
    real = service_lb.affine_select

    def stale(aff, number, client, *rest):
      ent = aff.get((number, client))
      age = ent.age if ent is not None else None
      got = real(aff, number, client, *rest)
      if age is not None and aff[(number, client)] is ent:
        ent.age = age
      return got
    monkeypatch.setattr(service_lb, "affine_select", stale)
    monkeypatch.setattr(service_lb, "affine_touch", lambda *a: None)
    assert _run(path)["interpreter"] == "fail"

  @pytest.mark.parametrize("path", _LEFT, ids=lambda p: p.stem)
  def test_an_interpreter_keeping_a_backend_that_left_goes_red(
      self, monkeypatch, path):
    real = service_lb.affine_select

    def keep(aff, number, client, timeout, table, alive, *rest):
      ent = aff.get((number, client))
      if ent is not None and ent.age <= timeout:
        alive = set(alive) | {service_lb._be_of(client, ent.ip, ent.port)}
      return real(aff, number, client, timeout, table, alive, *rest)
    monkeypatch.setattr(service_lb, "affine_select", keep)
    assert _run(path)["interpreter"] == "fail"

  def test_an_interpreter_reading_the_numbers_timeout_goes_red(
      self, monkeypatch):
    # The timeout read for the number an origin sends the flow to, not
    # the frontend's own: that number has none, so the hash decides.
    real = interpreter._svc_choose

    def by_number(state, td, ref, front_value, number, *rest):
      flags = front_value & ~service_lb.NUMBER_MAX
      return real(state, td, ref, flags | number, number, *rest)
    monkeypatch.setattr(interpreter, "_svc_choose", by_number)
    path = _DIR / "pass_origins_timeout_is_the_frontends_state_the_numbers.pkt"
    assert _run(path)["interpreter"] == "fail"

  # The emitted program.

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("path", _STATEFUL, ids=lambda p: p.stem)
  def test_an_object_choosing_statelessly_goes_red(self, monkeypatch,
                                                   path):
    real = emitter._svc_affinity_format

    def plain(ref, decls, v6, declared=""):
      out = real(ref, decls, v6, declared)
      fn = "fwl_svc6" if v6 else "fwl_svc"
      # IPv6's translation reads its flow through a pointer.
      flow = "f" if v6 else "&f"
      out["select"] = f"{fn}_select({flow}, number, affinity, &be)"
      return out
    monkeypatch.setattr(emitter, "_svc_affinity_format", plain)
    statuses = _run(path)
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  @pytest.mark.parametrize("stem,which,cut,paste", [
    # Never expires.
    ("pass_client_past_its_timeout_is_chosen_again", "_SVC_AFF_HELPERS",
     "if (now - a->seen <= (__u64)*secs * FWL_SVC_AFF_NS) {{",
     "if (1) {{"),
    # Always expired.
    ("pass_client_within_its_timeout_keeps_its_backend",
     "_SVC_AFF_HELPERS",
     "if (now - a->seen <= (__u64)*secs * FWL_SVC_AFF_NS) {{",
     "if (0) {{"),
    # The timeout in the wrong unit: every client expires at once.
    ("seq_sticky_within_the_timeout_then_chosen_again", "_SVC_AFF_HELPERS",
     "(__u64)*secs * FWL_SVC_AFF_NS", "(__u64)*secs"),
    # The generation not moved on past the timeout.
    ("pass_generation_counts_on_from_the_last", "_SVC_AFF_HELPERS",
     "      gen = a->gen + 1;", "      gen = a->gen;"),
    # The generation not used: every choice is generation 0.
    ("pass_client_past_its_timeout_is_chosen_again", "_SVC_AFF_HELPERS",
     "  g.sport = bpf_htons(gen);\n", "  g.sport = 0;\n"),
    # A remembered backend kept after it left.
    ("pass_remembered_backend_that_left_is_chosen_again",
     "_SVC_AFF_HELPERS", "if (fwl_svc_alive(number, a->ip, a->port)) {{",
     "if (1) {{"),
    # A dead backend's generation lost.
    ("pass_remembered_backend_that_left_is_chosen_again",
     "_SVC_AFF_HELPERS", "      gen = a->gen;\n", ""),
    # A new flow does not refresh its client.
    ("seq_each_new_flow_keeps_the_client_fresh", "_SVC_AFF_HELPERS",
     "        a->seen = now;\n", ""),
    # A packet of a flow does not refresh its client.
    ("seq_a_client_that_keeps_sending_keeps_its_backend",
     "_SVC_AFF_HELPERS", "a->seen = bpf_ktime_get_ns();", "(void)a;"),
    # The state keyed without the number: another Service's entry used.
    ("pass_another_services_entry_is_not_this_ones", "_SVC_AFF_HELPERS",
     "{{ .number = number, .client = f->saddr }}",
     "{{ .number = 8, .client = f->saddr }}"),
    # The state keyed by the frontend, not the client.
    ("pass_another_clients_entry_is_not_this_ones", "_SVC_AFF_HELPERS",
     ".client = f->saddr }}", ".client = bpf_htonl(0x0AF4000B) }}"),
    # The timeout read for the origin's number, not the frontend's.
    ("pass_origins_timeout_is_the_frontends_state_the_numbers",
     "_SVC_AFF_HELPERS", "lookup_elem(&{aff_map}, &front);",
     "lookup_elem(&{aff_map}, &number);"),
    # IPv6: never expires.
    ("pass_v6_client_past_its_timeout_is_chosen_again",
     "_SVC6_AFF_HELPERS",
     "if (now - a->seen <= (__u64)*secs * FWL_SVC_AFF_NS) {{",
     "if (1) {{"),
    # IPv6: the generation not moved on.
    ("seq_v6_sticky_within_the_timeout_then_chosen_again",
     "_SVC6_AFF_HELPERS", "      gen = a->gen + 1;", "      gen = a->gen;"),
    # IPv6: a remembered backend kept after it left.
    ("pass_v6_remembered_backend_that_left_is_chosen_again",
     "_SVC6_AFF_HELPERS",
     "if (fwl_svc6_alive(number, a->ip, a->port)) {{", "if (1) {{"),
    # IPv6: the client not copied into the key.
    ("pass_v6_client_within_its_timeout_keeps_its_backend",
     "_SVC6_AFF_HELPERS", "  fwl_svc6_cpy(ak.client, f->saddr);\n", ""),
    # IPv6: a packet of a flow does not refresh its client.
    ("seq_v6_a_client_that_keeps_sending_keeps_its_backend",
     "_SVC6_AFF_HELPERS", "    a->seen = bpf_ktime_get_ns();",
     "    (void)a;"),
  ])
  def test_a_broken_choice_fails_on_bpf(self, monkeypatch, stem, which,
                                        cut, paste):
    text = getattr(emitter, which)
    assert text.count(cut) == 1, (which, cut)
    monkeypatch.setattr(emitter, which, text.replace(cut, paste))
    statuses = _run(_DIR / f"{stem}.pkt")
    assert statuses["interpreter"] == "pass", statuses
    assert statuses["bpf"] == "fail", statuses

  @_SKIP_NO_BPF
  def test_a_seed_in_another_layout_goes_red(self, monkeypatch):
    # The BPF oracle's seed with `seen` after the backend: what a
    # disagreement between the oracle and the program's layout would
    # write. A seeded client then reads as seen at a time from nowhere.
    real = service_lb.aff_value_bytes

    def moved(ent, now):
      raw = real(ent, now)
      return raw[8:16] + raw[:8] + raw[16:]
    monkeypatch.setattr(service_lb, "aff_value_bytes", moved)
    paths = _cases("pass_client_within", "pass_v6_client_within")
    red = [p.stem for p in paths if _run(p)["bpf"] == "fail"]
    assert len(red) == len(paths), red


def _sock_failures(path: Path, c_source=None) -> list[str]:
  return socklb.run_case(socklb.load(path), c_source).failures


def _sock_object(path: Path, cut: str, paste: str) -> str:
  case = socklb.load(path)
  program = _program(case.source_fw)
  text = emitter.emit_socket_object(program, pinned=False)
  assert text.count(cut) >= 1, cut
  return text.replace(cut, paste)


@_SKIP_NO_BPF
class TestTheSocketPath:
  """The `.sock` cases, in the kernel and in the model."""

  @pytest.mark.parametrize("path", _SOCK, ids=lambda p: p.stem)
  def test_every_case_passes_as_written(self, path):
    assert _sock_failures(path) == []

  @pytest.mark.parametrize("stem,cut,paste", [
    # The socket path choosing statelessly.
    ("sock_bound_client_within_its_timeout_keeps_its_backend",
     "fwl_svc_choose(&f, number, number, affinity, &be)",
     "fwl_svc_select(&f, number, affinity, &be)"),
    ("sock_node_sockets_keep_one_backend_until_the_timeout",
     "fwl_svc_choose(&f, number, number, affinity, &be)",
     "fwl_svc_select(&f, number, affinity, &be)"),
    # A socket's datagram does not refresh its client.
    ("sock_a_udp_socket_that_keeps_sending_keeps_its_backend",
     "      fwl_svc_aff_touch(tf.saddr, number, be.ip, be.port);\n", ""),
    # A remembered backend kept after it left.
    ("sock_a_removed_backend_does_not_black_hole_the_node",
     "if (fwl_svc_alive(number, a->ip, a->port)) {", "if (1) {"),
    # IPv6: choosing statelessly.
    ("sock_v6_node_past_its_timeout_is_chosen_again",
     "fwl_svc6_choose(&f, number, number, affinity, &be)",
     "fwl_svc6_select(&f, number, affinity, &be)"),
  ])
  def test_a_broken_socket_object_goes_red_in_the_kernel(self, stem, cut,
                                                         paste):
    path = _DIR / f"{stem}.sock"
    bad = _sock_failures(path, _sock_object(path, cut, paste))
    assert any("kernel:" in f for f in bad), bad

  def test_a_model_without_state_goes_red(self, monkeypatch):
    monkeypatch.setattr(socklb.Tables, "apply", _no_timeouts(
      socklb.Tables.apply))
    for stem in ("sock_bound_client_within_its_timeout_keeps_its_backend",
                 "sock_node_sockets_keep_one_backend_until_the_timeout"):
      bad = _sock_failures(_DIR / f"{stem}.sock")
      assert any("model:" in f for f in bad), (stem, bad)


def _no_timeouts(real):
  def apply(self, table, kind, rows, add):
    if kind == "affinity":
      return None
    return real(self, table, kind, rows, add)
  return apply


_AGREE = """\
table services {
  kind = service
  max = 64
  backends = svc_backends
  affinity = svc_affinity
  source = "/var/lib/f/tables/services.txt"
  writable = true
}
table svc_backends {
  kind = backend
  max = 256
  source = "/var/lib/f/tables/svc_backends.txt"
  writable = true
}
table svc_affinity {
  kind = affinity
  max = 64
  source = "/var/lib/f/tables/svc_affinity.txt"
  writable = true
}

endpoints pods { services = services sockets = host }

@tc_ingress(pods)
allow
"""


@_SKIP_NO_BPF
def test_a_socket_and_a_packet_from_one_client_get_one_backend(tmp_path):
  """Over random backend sets and affinity states -- fresh, expired at a
  random generation, remembering a backend that left -- a socket bound
  to the client's address connecting to the frontend reaches the
  backend `@tc_ingress` gives that client's SYN from the same state."""
  rng = random.Random(41)
  client, vip = "10.0.0.1", "10.96.0.10"
  for trial in range(6):
    n = rng.randrange(2, 6)
    addrs = sorted({f"10.244.{rng.randrange(1, 4)}.{rng.randrange(2, 250)}"
                    for _ in range(n)})
    backends = [f"7/{a}:8080" for a in addrs]
    kind = trial % 3
    remembered = (f"10.244.9.{trial + 1}:8080" if kind == 2
                  else f"{rng.choice(addrs)}:8080")
    gen = rng.randrange(0, 50)
    age = 60 if kind == 1 else 5
    seed = (f"{{number: 7, client: \"{client}\", backend: "
            f"\"{remembered}\", gen: {gen}, age: {age}}}")
    sport = rng.randrange(20000, 60000)
    sock = tmp_path / f"agree{trial}.sock"
    sock.write_text(
      f"name: agree {trial}\nsource_fw: |\n"
      + "".join(f"  {line}\n" for line in _AGREE.splitlines())
      + f"table_data:\n  services: [\"{vip}:80/tcp=7+affinity\"]\n"
      f"  svc_backends: {backends}\n  svc_affinity: [\"7=30\"]\n"
      f"state:\n  aff:\n    - {seed}\n"
      f"steps:\n  - {{op: connect, proto: tcp, bind: \"{client}:{sport}\", "
      f"dst: \"{vip}:80\", expect: {{backend: any}}}}\n")
    got = socklb.run_case(socklb.load(sock))
    assert got.failures == [], got.failures
    by_socket = socklb.endpoint_text(got.kernel[0].backend)
    pk = tmp_path / f"agree{trial}.pkt"
    pk.write_text(
      f"name: agree {trial}\nsource_fw: |\n"
      + "".join(f"  {line}\n" for line in _AGREE.splitlines())
      + f"hook: tc_ingress\nendpoint_addrs: [\"{client}\"]\n"
      f"table_data:\n  services: [\"{vip}:80/tcp=7+affinity\"]\n"
      f"  svc_backends: {backends}\n  svc_affinity: [\"7=30\"]\n"
      f"state:\n  services:\n    aff:\n      - {seed}\n"
      f"test_packet:\n  builder: tcp(src_ip=\"{client}\", dst_ip=\"{vip}\", "
      f"src_port={sport}, dst_port=80, syn=true)\n"
      f"expected:\n  bpf_action: allow\n  output_packet:\n"
      f"    dst_ip: \"{by_socket.split(':')[0]}\"\n    dst_port: 8080\n")
    statuses = _run(pk)
    assert statuses == {"spec": "pass", "interpreter": "pass",
                        "bpf": "pass"}, (trial, by_socket, statuses)
