"""How many instructions the running kernel's verifier walks per program.

The verifier refuses a program once it has processed BPF_COMPLEXITY_LIMIT_
INSNS, 1,000,000 instructions, on its way through every path ("BPF
program is too large. Processed 1000001 insn"). How many it processes
for one object depends on the kernel: its pruning, its state
equivalence and how it treats a global function differ from one
release to the next. Measured on 2026-12-16, the `*-node` shapes'
uplink `@tc_egress` (agent/tests/test_stack_budget.py) took 506,732 on
Linux 6.6.164 and 164,204 on 6.12, 51% of the limit on f's floor, until
the masquerade's port walk became a global function (256k on 6.6).
Nothing short of loading the object shows it: the count is the
kernel's, not the object's.

`verified(obj)` loads every program of an object, its maps created
fresh and never pinned, and reads each one's `verified_insns`
(`struct bpf_prog_info`, Linux 5.16), which is the verifier's
"processed N insns". It needs CAP_BPF (`bpf_runner._can_load_bpf`) and
attaches nothing. `over(measured, headroom)` lists the programs above
`headroom` of the limit, which `agent/tests/test_insn_budget.py` holds
the agent's widest policies to.
"""
from __future__ import annotations

import ctypes
import dataclasses
import os
import pathlib

from . import bpf_runner

# The verifier's limit on the instructions it processes for one program
# (BPF_COMPLEXITY_LIMIT_INSNS, include/linux/bpf.h, the same since 5.2).
LIMIT = 1_000_000

# What a program may use of LIMIT on the kernel the test runs on: the
# rest is room for the next feature and for an older kernel's verifier,
# which walked the same object three times as far (6.6 against 6.12).
HEADROOM = 0.6

# `struct bpf_prog_info` (include/uapi/linux/bpf.h): its size up to
# `attach_btf_id`, and where `verified_insns` (a __u32) is. A kernel
# older than 5.16 leaves the field 0.
_INFO_SIZE = 232
_VERIFIED_INSNS_OFF = 216


@dataclasses.dataclass(frozen=True)
class Program:
  """One loaded program: its name and the instructions the verifier
  processed for it."""
  name: str
  insns: int

  def share(self) -> float:
    """The fraction of LIMIT it took."""
    return self.insns / LIMIT


def verified_insns_of(info: bytes) -> int:
  """`verified_insns` of a `struct bpf_prog_info` the kernel filled
  (at least up to the field; 0 when it is shorter)."""
  end = _VERIFIED_INSNS_OFF + 4
  if len(info) < end:
    return 0
  return int.from_bytes(info[_VERIFIED_INSNS_OFF:end], "little")


def _bind(libbpf) -> None:
  """The entry points beyond `bpf_runner`'s that loading needs."""
  libbpf.bpf_object__next_map.restype = ctypes.c_void_p
  libbpf.bpf_object__next_map.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
  libbpf.bpf_map__set_pin_path.restype = ctypes.c_int
  libbpf.bpf_map__set_pin_path.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
  libbpf.bpf_object__next_program.restype = ctypes.c_void_p
  libbpf.bpf_object__next_program.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p]
  libbpf.bpf_program__name.restype = ctypes.c_char_p
  libbpf.bpf_program__name.argtypes = [ctypes.c_void_p]
  libbpf.bpf_obj_get_info_by_fd.restype = ctypes.c_int
  libbpf.bpf_obj_get_info_by_fd.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.POINTER(ctypes.c_uint32)]


def _info(libbpf, fd: int) -> bytes:
  """The program `fd`'s `struct bpf_prog_info`."""
  buf = ctypes.create_string_buffer(_INFO_SIZE)
  size = ctypes.c_uint32(_INFO_SIZE)
  if libbpf.bpf_obj_get_info_by_fd(fd, buf, ctypes.byref(size)) != 0:
    raise OSError(ctypes.get_errno(), "bpf_obj_get_info_by_fd failed")
  return buf.raw[:size.value]


def verified(obj_path: pathlib.Path) -> dict[str, Program]:
  """{program: Program} of every program in the object at `obj_path`,
  loaded once. Its maps are made for the load alone: a bundle's maps
  carry LIBBPF_PIN_BY_NAME, and every pin path is cleared before the
  load, so nothing is pinned anywhere (not the host's /sys/fs/bpf) and
  no pinned map is reused.

  Raises BpfUnavailable without the privilege to load, and OSError
  (with the errno) when the kernel refuses the object.
  """
  if not bpf_runner._can_load_bpf():
    raise bpf_runner.BpfUnavailable("needs CAP_BPF to load BPF")
  libbpf = bpf_runner._open_libbpf()
  _bind(libbpf)
  obj = libbpf.bpf_object__open_file(str(obj_path).encode(), None)
  if not obj:
    raise OSError(ctypes.get_errno(), f"cannot open {obj_path}")
  try:
    m = libbpf.bpf_object__next_map(obj, None)
    while m:
      if libbpf.bpf_map__set_pin_path(m, None) != 0:
        raise OSError(ctypes.get_errno(), "bpf_map__set_pin_path failed")
      m = libbpf.bpf_object__next_map(obj, m)
    if libbpf.bpf_object__load(obj) != 0:
      err = ctypes.get_errno()
      raise OSError(err, f"loading {obj_path.name}: {os.strerror(err)}")
    out = {}
    p = libbpf.bpf_object__next_program(obj, None)
    while p:
      fd = libbpf.bpf_program__fd(p)
      name = libbpf.bpf_program__name(p).decode()
      if fd >= 0:
        out[name] = Program(name, verified_insns_of(_info(libbpf, fd)))
      p = libbpf.bpf_object__next_program(obj, p)
    return out
  finally:
    libbpf.bpf_object__close(obj)


def over(measured: dict[str, dict[str, Program]],
         headroom: float = HEADROOM) -> list[str]:
  """One line for each program of `measured` ({object: {program:
  Program}}) above `headroom` of LIMIT."""
  bound = int(LIMIT * headroom)
  return [f"{obj} {name}: {p.insns:,} instructions, {p.share():.0%} of "
          f"{LIMIT:,} (bound {bound:,})"
          for obj, progs in sorted(measured.items())
          for name, p in sorted(progs.items()) if p.insns > bound]
