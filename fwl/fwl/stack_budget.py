"""The BPF stack a program needs, as each kernel's verifier counts it.

The verifier refuses a program whose deepest chain of bpf-to-bpf calls
(the entry program and the subprograms, global ones included, it calls
on one path) needs more than MAX_BPF_STACK, 512 bytes:
"combined stack size of 2 calls is 544. Too large". Each frame is
counted rounded, and how depends on the kernel
(`kernel/bpf/verifier.c`, `check_max_stack_depth_subprog`):

- Linux 6.6 (to 6.8): `round_up(max_t(u32, stack_depth, 1), 32)`, "since
  this is granularity of interpreter stack size", JIT or not. A frame
  that touches no stack still counts 32.
- Linux 6.9 on (6.12 here), `round_up_stack_depth`: with the JIT
  (`prog->jit_requested`, as on every distribution kernel)
  `round_up(stack_depth, 16)`, so an empty frame counts 0; without it,
  as 6.6.

A subprogram's `stack_depth` is the deepest byte below the frame pointer
any access reaches, through `r10` itself or a pointer made from it and
handed to a helper, rounded up to 8 (`grow_stack_state`). This reads it
off the object's instructions (`llvm-objdump -dr`): the deepest offset
of each function, and its calls, each a relocation against the callee
in a relocatable object. That is what the verifier would see on every
path, so it is an upper bound: the verifier counts only what it reaches.

f's floor is Linux 6.6, so a program must fit both counts.
`agent/tests/test_stack_budget.py` holds the agent's policies to them,
and `python3 -m fwl.tools.stack_scan` measures any set of policies.
"""
from __future__ import annotations

import dataclasses
import pathlib
import re
import subprocess

# The verifier's limit on one chain of frames (MAX_BPF_STACK).
LIMIT = 512

# A stack slot's size (BPF_REG_SIZE): `stack_depth` is a multiple of it.
_SLOT = 8

def round_up(n: int, to: int) -> int:
  """`n` rounded up to a multiple of `to`."""
  return -(-n // to) * to

@dataclasses.dataclass(frozen=True)
class Kernel:
  """How one line of kernels counts a frame in a chain."""
  name: str
  # The multiple a frame is rounded up to.
  granule: int
  # The least `stack_depth` is counted as before rounding: 1 where the
  # kernel says `max_t(u32, stack_depth, 1)`, 0 where it does not.
  floor: int

  def frame(self, depth: int) -> int:
    """The bytes a frame of `depth` (the deepest offset any instruction
    reaches, 0 for none) counts for in a chain."""
    return round_up(max(round_up(depth, _SLOT), self.floor), self.granule)

# Linux 6.6.y, f's floor: every frame to 32, an empty one too.
LINUX_6_6 = Kernel("6.6", granule=32, floor=1)
# Linux 6.9 and later with the JIT: to 16, an empty frame 0.
LINUX_6_12 = Kernel("6.12", granule=16, floor=0)
KERNELS = (LINUX_6_6, LINUX_6_12)

@dataclasses.dataclass
class Func:
  """One function of an object: where it is, its depth, its calls."""
  section: str
  name: str
  start: int
  depth: int = 0
  # (section, byte offset) of each callee.
  calls: list = dataclasses.field(default_factory=list)

@dataclasses.dataclass(frozen=True)
class Chain:
  """A program's deepest chain on one kernel: its bytes, and each frame
  on it as `name=depth` (the depth before rounding)."""
  bytes: int
  frames: tuple

  def __str__(self) -> str:
    return f"{self.bytes} ({' -> '.join(self.frames)})"

_FUNC = re.compile(r"^([0-9a-f]+) <([^>]+)>:$")
_SECTION = re.compile(r"^Disassembly of section (\S+):$")
_INSN = re.compile(r"^\s*(\d+):\s+(.*)$")
_CALL = re.compile(r"^call (-?(?:0x)?[0-9a-f]+)$")
_RELOC = re.compile(r"R_BPF_64_32\s+(\S+)")
# A memory operand below the frame pointer: `*(u64 *)(r10 - 0x8)`.
_R10 = re.compile(r"r10 - (0x[0-9a-f]+|\d+)")
# A copy of the frame pointer, and an offset added to a copy:
# `r1 = r10`, `r1 += -0x30`.
_COPY = re.compile(r"^r(\d+) = r(\d+)$")
_ADD = re.compile(r"^r(\d+) \+= (-?(?:0x)?[0-9a-f]+)$")
# Any instruction that writes a register: its first operand.
_DEST = re.compile(r"^[rw](\d+) ")

def functions(objdump: str) -> list[Func]:
  """The functions of `llvm-objdump -dr --no-show-raw-insn` output.

  In a relocatable object every bpf-to-bpf call carries an R_BPF_64_32
  relocation against the callee's symbol (or its section's), the callee
  at (imm + 1) instructions from it; a call without one is a helper and
  has no frame. A function's depth is the deepest offset below `r10` a
  memory operand reaches or a pointer made from `r10` is moved to
  (passed to a helper, it is where the helper's access starts).
  """
  funcs = []
  section = ""
  call = None
  # Registers holding r10 plus an offset, in the function being read.
  ptrs = {}
  # (caller, symbol, imm) of each call: a callee may come later.
  calls = []
  for line in objdump.splitlines():
    m = _SECTION.match(line)
    if m:
      section = m.group(1)
      continue
    m = _FUNC.match(line)
    if m:
      funcs.append(Func(section, m.group(2), int(m.group(1), 16)))
      ptrs = {}
      continue
    m = _RELOC.search(line)
    if m:
      if call is not None:
        calls.append((funcs[-1], m.group(1), call))
      call = None
      continue
    m = _INSN.match(line)
    if not m or not funcs:
      continue
    text = m.group(2).strip()
    f = funcs[-1]
    for off in _R10.findall(text):
      f.depth = max(f.depth, int(off, 0))
    c = _CALL.match(text)
    call = int(c.group(1), 0) if c else None
    _follow_pointers(text, ptrs, f)
  by_name = {f.name: f for f in funcs}
  for caller, sym, imm in calls:
    base = by_name.get(sym)
    caller.calls.append((base.section if base else sym,
                         (base.start if base else 0) + (imm + 1) * 8))
  return funcs

def _follow_pointers(text: str, ptrs: dict, f: Func) -> None:
  """Tracks the registers that hold `r10` plus an offset through one
  instruction, deepening `f` by any such offset below the frame."""
  m = _COPY.match(text)
  if m:
    dst, src = int(m.group(1)), int(m.group(2))
    if src == 10:
      ptrs[dst] = 0
    elif src in ptrs:
      ptrs[dst] = ptrs[src]
    else:
      ptrs.pop(dst, None)
    return
  m = _ADD.match(text)
  if m and int(m.group(1)) in ptrs:
    reg = int(m.group(1))
    ptrs[reg] += int(m.group(2), 0)
    f.depth = max(f.depth, -ptrs[reg])
    return
  m = _DEST.match(text)
  if m and not text.startswith("*("):
    ptrs.pop(int(m.group(1)), None)
  if text.startswith("call"):
    # A call clobbers r0 to r5.
    for r in range(6):
      ptrs.pop(r, None)

def chains(funcs: list[Func], kernel: Kernel,
           where: str = "") -> dict[str, Chain]:
  """{program: its deepest chain on `kernel`} of an object's functions:
  every function outside `.text` is a program."""
  at = {(f.section, f.start): f for f in funcs}

  def callees(f):
    for key in f.calls:
      if key not in at:
        raise ValueError(f"{where}{f.name} calls {key}, not a function")
      yield at[key]

  def deepest(f, seen):
    if f.name in seen:
      raise ValueError(f"{where}recursion through {f.name}")
    best = Chain(0, ())
    for g in callees(f):
      c = deepest(g, seen | {f.name})
      if c.bytes > best.bytes:
        best = c
    return Chain(kernel.frame(f.depth) + best.bytes,
                 (f"{f.name}={f.depth}",) + best.frames)

  return {f.name: deepest(f, frozenset()) for f in funcs
          if f.section != ".text"}

def disassemble(obj: pathlib.Path) -> str:
  """`llvm-objdump -dr --no-show-raw-insn` of an object."""
  return subprocess.run(
      ["llvm-objdump", "-dr", "--no-show-raw-insn", str(obj)],
      check=True, capture_output=True, text=True).stdout

def measure(obj: pathlib.Path) -> dict[str, dict[str, Chain]]:
  """{kernel name: {program: chain}} of one object."""
  funcs = functions(disassemble(obj))
  return {k.name: chains(funcs, k, f"{obj}: ") for k in KERNELS}

def depths(funcs: list[Func], program: str) -> list[int]:
  """The depth of `program` and of every function it can reach, each
  rounded up to 8 as the verifier's `stack_depth` is: what a kernel's
  "stack depth" statistic lists for it, in some order."""
  by_name = {f.name: f for f in funcs}
  at = {(f.section, f.start): f for f in funcs}
  seen = []
  todo = [by_name[program]]
  while todo:
    f = todo.pop()
    if f.name in seen:
      continue
    seen.append(f.name)
    todo += [at[k] for k in f.calls]
  return sorted(round_up(by_name[n].depth, _SLOT) for n in seen)

def over(measured: dict[str, dict[str, Chain]],
         limit: int = LIMIT) -> list[str]:
  """`kernel program: chain` of every chain of `measure`'s result over
  `limit`."""
  return [f"{k} {p}: {c}" for k, progs in measured.items()
          for p, c in progs.items() if c.bytes > limit]
