"""The widest dual-stack policy the agent writes fits the BPF stack.

The verifier refuses a program whose deepest chain of bpf-to-bpf calls
needs more than 512 bytes of stack, each frame rounded up to 16 bytes
under the JIT ("combined stack size of 2 calls is 560. Too large" was
the pods' @tc_ingress of a dual-stack node with ipBlocks of both
families, before `fwl_v6_key`). Nothing smaller than the agent's own
text for the widest node exposes it: the frame is the sum of every
inlined Services, masquerade and policy path the zone has.

The widest shapes are dual-stack with ipBlocks of both families,
NodePorts, drop events, flow records (sampled, so the sample's hash is
there too), origins and affinity, natively routed or
through the tunnel, in the clear or with `encryption: wireguard`. This
measures each object's frames from its instructions (the deepest
`r10` offset of each function, as the verifier's `stack_depth` is) and
follows the calls, so it needs clang and llvm-objdump but no
privilege. On 2026-12-03 the widest, every pods @tc_ingress, was at
exactly 512: 456 (464 rounded) for the program and 48 for
`fwl_frag_note`.

With an FQDNPolicy the widest shapes also observe DNS answers in the
pods' @tc_egress and read what was learned in their @tc_ingress
(fwl's `observe dns_responses`, every value of its parse and every
key in a per-CPU slot): on 2026-12-03 the @tc_ingress stayed at 512
(the same 456 and 48), and the @tc_egress went from 400 (344 and 48)
to 448 (392 and 48).
"""

import dataclasses
import pathlib
import re
import shutil
import subprocess
import tempfile

import pytest

from f_agent import translate
from fwl import analyzer, bpf_runner, emitter, parser

# The verifier's limit on one chain of frames (MAX_BPF_STACK).
LIMIT = 512
# A frame's rounding under the JIT (kernel round_up_stack_depth).
ROUND = 16

_FUNC = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
_SECTION = re.compile(r"^Disassembly of section (\S+):$")
_INSN = re.compile(r"^\s*(\d+):\s+(.*)$")
_CALL = re.compile(r"^call (-?(?:0x)?[0-9a-f]+)$")
_RELOC = re.compile(r"R_BPF_64_32\s+(\S+)")
_R10 = re.compile(r"r10 - (0x[0-9a-f]+|\d+)")

@dataclasses.dataclass
class Func:
  """One function of an object: where it is, its frame, its calls."""
  section: str
  name: str
  start: int
  depth: int = 0
  # (section, byte offset) of each callee.
  calls: list = dataclasses.field(default_factory=list)

def _frames(objdump: str):
  """The functions of `llvm-objdump -dr --no-show-raw-insn` output.

  In a relocatable object every bpf-to-bpf call carries an
  R_BPF_64_32 relocation against the callee's symbol (or its
  section's), the callee at (imm + 1) instructions from it; a call
  without one is a helper and has no frame.
  """
  funcs = []
  section = ""
  call = None
  for line in objdump.splitlines():
    m = _SECTION.match(line)
    if m:
      section = m.group(1)
      continue
    m = _FUNC.match(line)
    if m:
      funcs.append(Func(section, m.group(2), int(m.group(1), 16)))
      continue
    m = _RELOC.search(line)
    if m:
      if call is not None:
        sym = m.group(1)
        base = next((f for f in funcs if f.name == sym), None)
        funcs[-1].calls.append(
            (base.section if base else sym,
             (base.start if base else 0) + (call + 1) * 8))
      call = None
      continue
    m = _INSN.match(line)
    if not m or not funcs:
      continue
    text = m.group(2).strip()
    for off in _R10.findall(text):
      funcs[-1].depth = max(funcs[-1].depth, int(off, 0))
    c = _CALL.match(text)
    call = int(c.group(1), 0) if c else None
  return funcs

def _rounded(depth: int) -> int:
  """A frame as the verifier counts it in a chain."""
  return -(-max(depth, 1) // ROUND) * ROUND

def chains(obj: pathlib.Path) -> dict:
  """{program: (deepest chain in bytes, [frame, ...])} of one object."""
  out = subprocess.run(
      ["llvm-objdump", "-dr", "--no-show-raw-insn", str(obj)],
      check=True, capture_output=True, text=True).stdout
  funcs = _frames(out)
  at = {(f.section, f.start): f for f in funcs}

  def callees(f):
    for key in f.calls:
      if key not in at:
        raise AssertionError(f"{f.name} calls {key}, not a function")
      yield at[key]

  def deepest(f, seen):
    if f.name in seen:
      raise AssertionError(f"recursion through {f.name} in {obj}")
    best = (0, [])
    for g in callees(f):
      d = deepest(g, seen | {f.name})
      best = max(best, d)
    return (_rounded(f.depth) + best[0], [f"{f.name}={f.depth}"] + best[1])

  return {f.name: deepest(f, frozenset()) for f in funcs
          if f.section != ".text"}

def _widest():
  """The widest dual-stack shapes: (name, policy text)."""
  for routing in ("native", "tunnel"):
    for enc in ("none", "wireguard"):
      for fqdn in (False, True):
        cfg = translate.Config(node_name="n1", routing=routing,
                               nodeports=True, drop_events=100,
                               flow_records=100, flow_sample=4,
                               encryption=enc)
        yield (f"{routing}-{enc}" + ("-fqdn" if fqdn else ""),
               translate.render(cfg, dual=True, blocks=(4, 6),
                                origins=True, affinity=True,
                                fqdn_on=fqdn))

def measure(text: str, work: pathlib.Path) -> dict:
  """{object: {program: (chain, frames)}} of a policy text's bundle."""
  files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
  work.mkdir(parents=True, exist_ok=True)
  for name, src in files.items():
    if not name.endswith(".bpf.c"):
      (work / name).write_text(src)
  res = {}
  for name, src in sorted(files.items()):
    if not name.endswith(".bpf.c"):
      continue
    # Each in a directory of its own, beside the headers it includes.
    one = work / name.removesuffix(".bpf.c")
    one.mkdir()
    for h in work.glob("*.h"):
      shutil.copy(h, one / h.name)
    with bpf_runner.compile_c(src, work_dir=one) as c:
      res[name.removesuffix(".bpf.c")] = chains(c.obj_path)
  return res

@pytest.fixture(scope="module")
def measured():
  """Every widest shape, measured once."""
  if shutil.which("llvm-objdump") is None or shutil.which("clang") is None:
    pytest.skip("clang or llvm-objdump not found")
  res = {}
  with tempfile.TemporaryDirectory() as d:
    try:
      for name, text in _widest():
        res[name] = measure(text, pathlib.Path(d) / name)
    except bpf_runner.BpfUnavailable as exc:
      pytest.skip(str(exc))
  return res

def test_the_widest_shapes_fit_the_stack(measured):
  over = []
  for shape, objs in measured.items():
    for obj, progs in objs.items():
      for prog, (chain, frames) in progs.items():
        print(f"{shape:18} {obj:18} {prog:16} {chain:4} "
              f"{' -> '.join(frames)}")
        if chain > LIMIT:
          over.append(f"{shape} {obj} {prog}: {chain} "
                      f"({' -> '.join(frames)})")
  assert not over, "over the verifier's 512 bytes:\n" + "\n".join(over)

def test_the_pods_programs_are_measured(measured):
  # The two the limit was hit on must be found, with their
  # subprograms, or the test above passes on nothing.
  for objs in measured.values():
    ingress = objs["pods.tc_ingress"]["fwl_tc_ingress"]
    assert ingress[0] > 400
    assert len(ingress[1]) == 2
    assert objs["pods.tc_egress"]["fwl_tc_egress"][0] > 300

def test_fqdn_adds_nothing_to_the_pods_sending_hook(measured):
  # The egress check's two reads of what was learned build their keys
  # in the parse's per-CPU slot: the hook already at 512 does not grow.
  for routing in ("native", "tunnel"):
    plain = measured[f"{routing}-none"]
    fqdn = measured[f"{routing}-none-fqdn"]
    assert fqdn["pods.tc_ingress"] == plain["pods.tc_ingress"]
    # The observe is in the receiving hook, which had room.
    egress = fqdn["pods.tc_egress"]["fwl_tc_egress"]
    assert egress[0] <= LIMIT
    assert "observe dns_responses" in text_of(routing)

def text_of(routing):
  """The widest FQDN text of `routing`, for what it must contain."""
  return dict(_widest())[f"{routing}-none-fqdn"]

def test_encryption_adds_nothing_to_the_pods_frames(measured):
  for routing in ("native", "tunnel"):
    clear = measured[f"{routing}-none"]
    wg = measured[f"{routing}-wireguard"]
    assert measured[f"{routing}-wireguard-fqdn"]["pods.tc_ingress"] == (
      measured[f"{routing}-none-fqdn"]["pods.tc_ingress"])
    for obj in ("pods.tc_ingress", "pods.tc_egress"):
      assert wg[obj] == clear[obj]

def test_a_chain_is_the_deepest_path_not_the_sum(tmp_path):
  # Two sibling subprograms: the chain is the program and the larger.
  src = """
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
static __noinline int a(volatile char *p) {
  volatile char x[40]; x[0] = p[0]; return x[0];
}
static __noinline int b(volatile char *p) {
  volatile char y[100]; y[0] = p[0]; return y[0];
}
SEC("tc") int prog(struct __sk_buff *ctx) {
  volatile char z[200]; z[0] = ctx->len;
  return a(z) + b(z);
}
char LICENSE[] SEC("license") = "GPL";
"""
  if shutil.which("llvm-objdump") is None:
    pytest.skip("llvm-objdump not found")
  try:
    with bpf_runner.compile_c(src, work_dir=tmp_path) as c:
      got = chains(c.obj_path)["prog"]
  except bpf_runner.BpfUnavailable as exc:
    pytest.skip(str(exc))
  frames = dict(f.split("=") for f in got[1])
  assert list(frames) == ["prog", "b"]
  assert got[0] == _rounded(int(frames["prog"])) + _rounded(
      int(frames["b"]))
