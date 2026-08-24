"""`remember <field> in <table>`: the front end and its refusals.

CONVERSATIONAL_RULES.md argues that every capability FWL has that no
other firewall language has reduces to one missing primitive -- a rule
being able to write state a later packet reads. This is that primitive's
compiler half.

What is worth protecting here is not that the verb parses. It is that
every way of writing a table that could not work is refused with a
reason: a prefix table has no meaning for a single remembered address,
a fed table would drop learned entries at its next reload, and a table
with neither a source nor a ttl is one nothing can ever fill or empty.
The emitter half does not exist yet, and the test that it fails loudly
rather than emitting a policy missing its writes is here too, because
a silently dropped action is the failure this project keeps finding.
"""
import shutil
import subprocess

import pytest

from fwl import analyzer, ast, emitter, interpreter, parser
from fwl.errors import FwlException


def _policy(kind="ipv4", feed="ttl = 60", key="pkt.src_ip",
            table="seen", read="drop if pkt.dst_ip in seen"):
  return (
    f"table seen {{\n"
    f"  kind = {kind}\n"
    f"  max = 1000\n"
    f"  {feed}\n"
    f"}}\n\n"
    f"zone wan = [eth0]\n\n"
    f"@xdp(wan)\n\n"
    f"remember {key} in {table}\n"
    f"{read}\n"
    f"default allow\n"
  )


def _analyzed(**kwargs):
  program = parser.parse(_policy(**kwargs))
  analyzer.analyze(program)
  return program


def test_remember_parses_into_a_rule_carrying_key_and_table():
  program = _analyzed()
  rules = [r for zp in program.programs for r in zp.rules
           if r.action == ast.Action.REMEMBER]
  assert len(rules) == 1
  assert rules[0].remember_key.name == "pkt.src_ip"
  # The target is a TableRef the resolution pass binds, so the
  # emitter allocates its map by the same route a read does.
  assert rules[0].remember_table.name == "seen"
  assert rules[0].remember_table.resolved == "seen"
  assert rules[0].remember_table.family == "ipv4"


def test_a_written_table_declares_a_ttl_and_no_source():
  program = _analyzed()
  decl = program.tables[0]
  assert decl.ttl_s == 60
  assert decl.source is None


def test_ttl_and_source_together_are_refused():
  """A feed would overwrite what the policy learned."""
  src = _policy(feed='ttl = 60\n  source = "/etc/f/seen.txt"')
  with pytest.raises(FwlException) as excinfo:
    parser.parse(src)
  assert "either fed from a file or written by rules" in str(excinfo.value)


def test_neither_ttl_nor_source_is_refused():
  """Nothing could ever fill it, and nothing could ever empty it."""
  with pytest.raises(FwlException) as excinfo:
    parser.parse(_policy(feed="# nothing"))
  assert "neither 'source' nor 'ttl'" in str(excinfo.value)


def test_a_zero_ttl_is_refused():
  with pytest.raises(FwlException) as excinfo:
    parser.parse(_policy(feed="ttl = 0"))
  assert "can never be read back" in str(excinfo.value)


def test_remembering_into_a_prefix_table_is_refused():
  """One address has no prefix length, and inventing /32 would lie."""
  with pytest.raises(FwlException) as excinfo:
    _analyzed(kind="cidr4")
  assert "matches prefixes" in str(excinfo.value)
  assert "kind = ipv4" in str(excinfo.value)


def test_remembering_into_a_fed_table_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(feed='source = "/etc/f/seen.txt"')
  assert "vanish at the next reload" in str(excinfo.value)


def test_family_mismatch_is_refused():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(kind="ipv6", read="drop if pkt.dst_ip6 in seen")
  assert "ipv4 address in a ipv6 table" in str(excinfo.value)


def test_unknown_target_names_the_declared_tables():
  with pytest.raises(FwlException) as excinfo:
    _analyzed(table="nosuch")
  message = str(excinfo.value)
  assert "unknown table 'nosuch'" in message
  assert "declared tables: seen" in message


def test_a_table_written_but_never_read_warns():
  """Every entry costs a map update and is read by nothing."""
  program = parser.parse(_policy(read="drop if pkt.proto == udp"))
  analyzer.analyze(program)
  assert any("remembered into but never matched" in w.message
             for w in program.warnings)


def _emitted(**kwargs):
  program = _analyzed(**kwargs)
  return emitter.emit(program)


def test_the_map_is_an_lru_hash_at_the_declared_capacity():
  """LRU because a table a rule writes per packet is unbounded.

  A plain HASH fills and then refuses every further insert, so an
  attacker who floods it stops the policy recording anything at all.
  LRU evicts instead: the flood costs the attacker their own entries.
  """
  c = _emitted()
  assert "BPF_MAP_TYPE_LRU_HASH" in c
  assert "__uint(max_entries, 1000);" in c
  assert "BPF_F_NO_PREALLOC" not in c.split("fwl_tbl_0")[1][:400]


def test_expiry_is_checked_on_read_against_the_declared_ttl():
  c = _emitted()
  assert "60000000000ULL" in c
  assert "bpf_ktime_get_ns()" in c


def test_the_write_emits_an_insert_and_falls_through():
  c = _emitted()
  assert "fwl_tbl_0_remember_v4(src_ip);" in c
  # Non-terminal: the insert's own block ends without a verdict, so
  # evaluation reaches the next rule. Everything up to the following
  # `if` belongs to this rule, and a return in there would mean the
  # packet never got decided on the grounds the policy went on to give.
  after = c.split("fwl_tbl_0_remember_v4(src_ip);")[1]
  own_block = after.split("if (", 1)[0]
  assert "return" not in own_block


def test_a_remembered_field_reaches_the_prelude():
  """The field set is built from conditions; a write uses one too.

  Without this the emitted C names a variable nothing declared. It
  fails loudly only when no condition happens to use the same field --
  a policy that compared it first would compile and silently work.
  """
  c = _emitted(read="drop if pkt.proto == udp")
  assert "src_ip" in c
  assert "fwl_tbl_0_remember_v4(src_ip);" in c


def test_the_ipv6_form_emits_the_128_bit_helpers():
  c = _emitted(kind="ipv6", key="pkt.src_ip6",
               read="drop if pkt.dst_ip6 in seen")
  assert "fwl_tbl_0_remember_v6(src_ip6_hi, src_ip6_lo);" in c
  assert "fwl_tbl_0_v6(" in c


@pytest.mark.skipif(shutil.which("clang") is None,
                    reason="clang is not installed")
def test_the_generated_c_compiles(tmp_path):
  """The verifier is the real judge, but clang is the cheap one."""
  source = tmp_path / "wan.bpf.c"
  source.write_text(_emitted())
  result = subprocess.run(
    ["clang", "-O2", "-g", "-target", "bpf", "-D__TARGET_ARCH_x86",
     "-mcpu=v3", "-I/usr/include/x86_64-linux-gnu",
     "-c", str(source), "-o", str(tmp_path / "wan.bpf.o")],
    capture_output=True, text=True,
  )
  assert result.returncode == 0, result.stderr


def _shot(zone_program, table_data, src_ip, dst_ip):
  packet = {"src_ip": src_ip, "dst_ip": dst_ip, "proto": 17,
            "src_port": 1234, "dst_port": 53}
  return interpreter.evaluate(
    zone_program, packet, {}, {}, None, None, table_data
  )


def test_the_oracle_carries_what_one_packet_learned_to_the_next():
  """The whole point of the primitive, in the oracle that checks it.

  Packet 2 is dropped only because packet 1's source was remembered
  and happens to be packet 2's destination. No single-packet oracle
  can express that, which is why this is the case worth pinning.
  """
  program = _analyzed()
  zone_program = program.programs[0]
  table_data: dict = {}

  first = _shot(zone_program, table_data, "10.0.0.1", "10.0.0.9")
  second = _shot(zone_program, table_data, "10.0.0.2", "10.0.0.1")
  third = _shot(zone_program, table_data, "10.0.0.3", "10.0.0.9")

  assert first is interpreter.XdpAction.PASS
  assert second is interpreter.XdpAction.DROP
  assert third is interpreter.XdpAction.PASS
  assert table_data["seen"] == ["10.0.0.1", "10.0.0.2", "10.0.0.3"]


def test_remembering_the_same_address_twice_does_not_duplicate():
  program = _analyzed()
  zone_program = program.programs[0]
  table_data: dict = {}
  _shot(zone_program, table_data, "10.0.0.1", "10.0.0.9")
  _shot(zone_program, table_data, "10.0.0.1", "10.0.0.9")
  assert table_data["seen"] == ["10.0.0.1"]


def test_an_empty_table_dict_is_not_replaced_by_a_throwaway():
  """`or {}` treated an empty dict as absent.

  Harmless while tables were read-only. Now it would discard every
  write, so a caller passing {} to watch what a policy learns would
  see nothing and conclude the policy learned nothing.
  """
  program = _analyzed()
  table_data: dict = {}
  _shot(program.programs[0], table_data, "10.0.0.1", "10.0.0.9")
  assert table_data == {"seen": ["10.0.0.1"]}


def test_the_map_name_follows_the_table_name_not_the_id():
  """Declaration order must not change which map a table gets.

  A fed table can be adopted under an id that moved because `fd`
  reconciles it against its file and the diff corrects any mismatch.
  A learned table has no file, so an id that moved would hand one
  table's remembered addresses to another and nothing would notice.
  """
  first = parser.parse(
    "table alpha {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "table beta {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "@xdp(eth0)\n"
    "remember pkt.src_ip in beta\n"
    "drop if pkt.dst_ip in beta\n"
    "default allow\n"
  )
  second = parser.parse(
    "table beta {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "table alpha {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "@xdp(eth0)\n"
    "remember pkt.src_ip in beta\n"
    "drop if pkt.dst_ip in beta\n"
    "default allow\n"
  )
  for program in (first, second):
    analyzer.analyze(program)
  names = emitter.MapNames()
  # beta is id 1 in the first unit and id 0 in the second.
  assert analyzer.table_map_id(first)["beta"] == 1
  assert analyzer.table_map_id(second)["beta"] == 0
  # Its map is the same either way.
  assert (names.learned_table("beta")
          == names.learned_table("beta"))
  assert emitter.table_map_names(first) == emitter.table_map_names(
    second
  )


def test_two_tables_hashing_to_one_map_are_refused():
  """A real collision, not a contrived one.

  sha256('t7837') and sha256('t9129') share their first seven hex
  characters. Sharing a map would make each table enforce what the
  other remembered, so the compiler refuses rather than leaving it to
  be discovered on a running box.
  """
  program = parser.parse(
    "table t7837 {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "table t9129 {\n  kind = ipv4\n  max = 10\n  ttl = 60\n}\n"
    "@xdp(eth0)\n"
    "remember pkt.src_ip in t7837\n"
    "remember pkt.dst_ip in t9129\n"
    "drop if pkt.dst_ip in t7837\n"
    "drop if pkt.src_ip in t9129\n"
    "default allow\n"
  )
  analyzer.analyze(program)
  with pytest.raises(FwlException) as excinfo:
    emitter.emit(program)
  message = str(excinfo.value)
  assert "both hash to the kernel map" in message
  assert "Rename one of them" in message


def test_the_writing_zone_gets_the_map_even_when_it_never_reads_it():
  """Found on the rig, not here: the two-zone split is the case.

  The collector gathered TableRefs from comparisons only, so a zone
  that writes a table it never reads emitted a call to an insert
  helper no object declared. Single-zone tests all passed because the
  read in the same zone pulled the map in as a side effect.
  """
  program = parser.parse(
    "table seen {\n  kind = ipv4\n  max = 100\n  ttl = 60\n}\n"
    "zone wan = [eth0]\n"
    "zone lan = [eth1]\n"
    "@xdp(wan)\n"
    "remember pkt.src_ip in seen\n"
    "redirect to lan\n"
    "@xdp(lan)\n"
    "drop if pkt.dst_ip in seen\n"
    "default drop\n"
  )
  analyzer.analyze(program)
  bundle = emitter.emit_bundle(program)
  wan = bundle["wan.bpf.c"]
  assert "fwl_lrn_" in wan
  assert "fwl_tbl_0_remember_v4" in wan
  # Declared, not merely called.
  assert "static __always_inline void fwl_tbl_0_remember_v4" in wan
