"""An IPv6 table's lookup key is built off the stack.

A dual-stack pod hook reads `ipcache6` for the peer of every policy
pair, and `cidrcache6` too once a NetworkPolicy has an IPv6 ipBlock.
With each inlined read's 20-byte key in the frame, the agent's policy
for that node (tests/e2e/kind_dualstack.py check D4) failed the
verifier: "combined stack size of 2 calls is 560. Too large". The key
is now built in `fwl_v6_key`, a one-slot per-CPU array as the policy
pair's key is (`fwl_pair_key`); the corpus (27_tables, 45_policy_tables)
holds what the lookups answer.
"""

import re
import shutil
import subprocess

import pytest

from fwl import analyzer, bpf_runner, emitter, parser

_PROGRAM = """\
table ipcache6 {
  kind = cidr6
  value = ident
  max = 64
  source = "/var/lib/f/tables/ipcache6.txt"
  writable = true
}
table cidrcache6 {
  kind = cidr6
  value = ident
  max = 64
  source = "/var/lib/f/tables/cidrcache6.txt"
  writable = true
}
table hosts6 {
  kind = ipv6
  max = 64
  source = "/var/lib/f/tables/hosts6.txt"
}

endpoints pods

@tc_ingress(pods)
drop if pkt.src_ip6 in hosts6
allow if ident(pkt.dst_ip6, ipcache6) == 7
allow if ident(pkt.src_ip6, cidrcache6) == 8
allow if ident(pkt.dst_ip6, cidrcache6) == 12
default drop
"""


def _emit() -> str:
  return emitter.emit(analyzer.analyze(parser.parse(_PROGRAM)))


def test_no_v6_key_on_the_stack():
  text = _emit()
  for tid in range(3):
    assert f"struct fwl_tbl_{tid}_key key" not in text
  assert "bpf_map_lookup_elem(&fwl_v6_key, &slot)" in text
  # A trie is given the whole key, a hash only the address.
  assert ", k) != 0;" in text
  assert ", k->ip) != 0;" in text


def test_the_slot_is_declared_once_whatever_emits_it():
  text = _emit()
  # Each IPv6 table carries the guarded declaration; the guard keeps
  # one of them.
  assert text.count("#ifndef FWL_V6_KEY_DECLARED") == 3
  assert text.count("} fwl_v6_key SEC") == 3
  assert "BPF_MAP_TYPE_PERCPU_ARRAY" in text


def _max_stack(obj) -> int:
  """The deepest frame offset any instruction of the object reaches."""
  out = subprocess.run(["llvm-objdump", "-d", str(obj)], check=True,
                       capture_output=True, text=True).stdout
  found = re.findall(r"r10 - (0x[0-9a-f]+|\d+)", out)
  return max((int(m, 0) for m in found), default=0)


def test_it_compiles_and_the_frame_does_not_grow_per_read():
  if shutil.which("llvm-objdump") is None:
    pytest.skip("llvm-objdump not found")
  more = _PROGRAM.replace(
    "default drop",
    "allow if ident(pkt.src_ip6, ipcache6) == 9\n"
    "allow if ident(pkt.dst_ip6, cidrcache6) == 10\n"
    "allow if ident(pkt.dst_ip6, ipcache6) == 11\n"
    "default drop")
  try:
    with bpf_runner.compile_c(_emit()) as a, bpf_runner.compile_c(
        emitter.emit(analyzer.analyze(parser.parse(more)))) as b:
      assert _max_stack(b.obj_path) <= _max_stack(a.obj_path)
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
