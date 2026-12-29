"""BPF_PROG_RUN harness — pure Python via ctypes against libbpf.

Given BPF C source and a packet bytes blob, compiles via
`clang -target bpf`, loads via bpf(BPF_PROG_LOAD), runs via
bpf(BPF_PROG_RUN), and returns the verdict -- an XDP action, or for a
tc (`sched_cls`) object (IV-A4) the TC_ACT_* code mapped onto the same
PASS / DROP the interpreter speaks.

Requires CAP_BPF (or root) on a Linux host with libbpf installed.
When that capability is not available, run() raises BpfUnavailable
with a clear message; the runner uses this to skip the BPF oracle
gracefully rather than failing the whole test suite.
"""
from __future__ import annotations
import contextlib
import ctypes
import errno
import os
import platform
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import drop_abi
from . import flow_abi
from . import log_abi
from . import node_sockets
from . import verdict_abi
from .interpreter import DropEvent, FlowRecord, XdpAction


class BpfUnavailable(RuntimeError):
  """Raised when BPF_PROG_RUN is not available in this environment.

  Reasons include: libbpf not installed, kernel
  unprivileged_bpf_disabled=2 with no CAP_BPF, missing clang.
  """


class ClockBeforeBoot(BpfUnavailable):
  """Raised when a case needs an entry older than the host has been up.

  The program's clock is `bpf_ktime_get_ns`, CLOCK_MONOTONIC, which
  starts near 0 at boot and which no test can move. The oracles make
  time pass by moving an entry's timestamp back instead (`age_map`, a
  seeded `age`), and a timestamp cannot go below 0: on a host up for
  12 hours, an entry aged a day would read 12 hours old, and a case
  about a day's lifetime would fail for the host's sake, not the
  program's. A real clock offset would mean compiling another program
  than the one under test, so the BPF oracle skips such a case instead,
  saying why; the specification and the interpreter still run it.
  """


def before_boot(age_ns: int, now_ns: int) -> str:
  """What `ClockBeforeBoot` says: the age a case asks for, and how long
  the host has been up."""
  return (f"this case ages an entry {age_ns / 1e9:,.0f} s, and the host "
          f"has been up {now_ns / 1e9:,.0f} s: bpf_ktime_get_ns cannot "
          f"read a time before boot")


@dataclass(frozen=True)
class LogEvent:
  """A log event read from the BPF ring buffer.

  `zone_id` is the raw tag the datapath wrote (`log_abi.zone_id` of
  the emitting zone's name). It is kept numeric here because this
  module reads a ring, not a compilation: resolving it to a zone name
  needs the id -> name table, which the caller has (the AST it emitted,
  or a bundle's `manifest.json["zone_ids"]`) and this module does not.
  """
  zone_id: int
  rule_index: int
  proto: str
  src_ip: str
  dst_ip: str
  src_port: int
  dst_port: int
  syn: bool
  ack: bool


@dataclass(frozen=True)
class RunResult:
  """Full result of a BPF_PROG_TEST_RUN execution."""
  action: XdpAction
  counter_deltas: dict[int, int]
  log_events: list[LogEvent]
  # The packet as the program left it (rewritten headers for a NAT
  # program). Phase 5 output-packet verification compares this against
  # the .pkt's expected.output_packet.
  output_packet: bytes = b""
  # Per-endpoint anti-spoofing: `fwl_ep_guard` slots this run moved
  # (slot -> delta), empty for an object without the source check. The
  # runner names the slots from the emitted #defines.
  guard_deltas: dict[int, int] = field(default_factory=dict)
  # Services: `fwl_svc_stats` slots this run moved (slot -> delta), and
  # every entry of `fwl_svc_fwd` / `fwl_svc_rev` after it, by map name
  # ({key bytes: value bytes}). Empty for an object without Services.
  service_deltas: dict[int, int] = field(default_factory=dict)
  service_flows: dict[str, dict[bytes, bytes]] = field(
    default_factory=dict)
  # Masquerade: `fwl_masq_stats` slots this run moved, and every entry
  # of `fwl_nat` and `conntrack` after it, by map name. Empty for an
  # object without them.
  masq_deltas: dict[int, int] = field(default_factory=dict)
  # Direct server return: `fwl_dsr_stats` slots this run moved.
  dsr_deltas: dict[int, int] = field(default_factory=dict)
  nat_maps: dict[str, dict[bytes, bytes]] = field(default_factory=dict)
  # Every entry of `conntrack` and `conntrack6` after the run (a
  # sequence step), by map name. Empty for an object without them.
  ct_maps: dict[str, dict[bytes, bytes]] = field(default_factory=dict)
  # Encapsulation: `fwl_tun_stats` slots this run moved, and the skb's
  # mark as the program left it (a tc run given a mark; None otherwise).
  tunnel_deltas: dict[int, int] = field(default_factory=dict)
  mark_out: int | None = None
  # Drop events: the `fwl_drop_events` records this run wrote, and the
  # `fwl_drop_stats` slots it moved (slot -> delta). Empty for an object
  # of a zone without `drop_events`.
  drop_events: list[DropEvent] = field(default_factory=list)
  drop_deltas: dict[int, int] = field(default_factory=dict)
  # Each of those records' policy id (`drop_abi.policy_id`), in order.
  drop_policy_ids: list[int] = field(default_factory=list)
  # Flow records: the `fwl_flow_events` records this run wrote, the
  # `fwl_flow_stats` slots it moved, and each record's policy id.
  flow_records: list[FlowRecord] = field(default_factory=list)
  flow_deltas: dict[int, int] = field(default_factory=dict)
  flow_policy_ids: list[int] = field(default_factory=list)
  # Verdict counters: the `fwl_verdicts` rows this run moved, by verdict
  # name, each {"packets": n, "bytes": n}. Empty for an object of a
  # zone without `stats`.
  verdict_deltas: dict[str, dict[str, int]] = field(default_factory=dict)


@dataclass
class CompileResult:
  """Output of compiling BPF C with clang.

  Also a context manager. `compile_c` makes a temporary directory when
  the caller does not supply one, and leaving the `with` block removes
  it; a caller that passed its own `work_dir` owns that directory and
  it is never touched. Callers that only want to know whether the
  source compiles should use `check_compiles`, which cleans up for
  them.

  Not cleaning up is a real failure mode, not an untidiness: one
  directory per compile filled a 2 GiB tmpfs with 84k of them and
  killed a measurement run with ENOSPC.
  """
  obj_path: Path
  source_path: Path
  # The directory to remove on cleanup, or None when the caller
  # supplied `work_dir` and therefore owns it.
  owned_dir: Path | None = None

  def __enter__(self) -> "CompileResult":
    return self

  def __exit__(self, *exc_info) -> None:
    self.cleanup()

  def cleanup(self) -> None:
    """Remove the temporary directory this compile created, if any."""
    if self.owned_dir is not None:
      shutil.rmtree(self.owned_dir, ignore_errors=True)
      self.owned_dir = None


# BPF ISA v4 added `gotol`, a 32-bit unconditional jump, which is what
# removes LLVM's signed 16-bit branch range. The kernel gained the
# instruction in 6.6, so an object built this way will not load on
# anything older -- the bundle records the floor and `fd` checks it.
BPF_ISA_MIN_KERNEL = {"v4": "6.6"}


def compile_c(c_source: str, work_dir: Path | None = None,
              cpu: str | None = None) -> CompileResult:
  """Compile BPF C to a relocatable object via clang.

  `cpu` is passed straight to `-mcpu=`. None means clang's default,
  which is the widest kernel compatibility and a signed 16-bit branch
  offset; "v4" buys a 32-bit jump at the price of needing kernel 6.6.
  `fwl compile --bundle` asks for it only after clang has refused the
  default with `Branch target out of insn range`, never from an
  estimate: a Tier 2 body of 1,200 branches estimates at 29,000
  instructions and assembles to 161, so an estimate would stamp a
  kernel floor onto bundles that load anywhere.

  This runs in any environment with clang installed (no kernel
  privileges required), so it acts as a partial verification oracle
  even when full BPF_PROG_RUN is unavailable: structurally broken
  emitter output fails here.

  The result owns a temporary directory unless `work_dir` is given, so
  use it as a context manager (or call `cleanup()`) once the object
  file has been consumed. A caller that needs its object to outlive
  the call passes `work_dir` explicitly and owns it, as `fwl compile
  --bundle-dir` does.

  Raises BpfUnavailable if clang is missing.
  Raises subprocess.CalledProcessError if compilation fails — the
  stderr of clang is included in the exception.
  """
  if shutil.which("clang") is None:
    raise BpfUnavailable("clang not found on PATH")

  owned_dir: Path | None = None
  if work_dir is None:
    work_dir = Path(tempfile.mkdtemp(prefix="fwl-bpf-"))
    owned_dir = work_dir
  work_dir.mkdir(parents=True, exist_ok=True)

  src_path = work_dir / "fwl_prog.bpf.c"
  obj_path = work_dir / "fwl_prog.bpf.o"
  src_path.write_text(c_source, encoding="utf-8")

  cmd = [
    "clang",
    "-O2",
    "-g",
    "-target", "bpf",
  ]
  if cpu:
    cmd.append(f"-mcpu={cpu}")
  cmd += [
    "-c", str(src_path),
    "-o", str(obj_path),
  ]
  for path in _ARCH_INCLUDE_PATHS:
    if path.exists():
      cmd.extend(["-I", str(path)])

  try:
    subprocess.run(cmd, check=True, capture_output=True)
  except BaseException:
    # A failed compile has no artifacts worth keeping, and its caller
    # gets an exception rather than a result it could clean up.
    if owned_dir is not None:
      shutil.rmtree(owned_dir, ignore_errors=True)
    raise
  return CompileResult(
    obj_path=obj_path, source_path=src_path, owned_dir=owned_dir
  )


def check_compiles(c_source: str, cpu: str | None = None) -> None:
  """Compile `c_source` and discard the object.

  For callers that use clang purely as an oracle — the object is never
  loaded, only the absence of an exception matters. Raises the same
  exceptions as `compile_c`.
  """
  with compile_c(c_source, cpu=cpu):
    pass


# Debian/Ubuntu multiarch installs put asm/* under a triplet path
# clang -target bpf doesn't search by default. Add anything that
# exists; missing entries are silently skipped on other distros.
_ARCH_INCLUDE_PATHS = [
  Path("/usr/include/x86_64-linux-gnu"),
  Path("/usr/include/aarch64-linux-gnu"),
]


# Linux capability numbers, from <linux/capability.h>.
_CAP_SYS_ADMIN = 21
_CAP_BPF = 39


def caps_allow_bpf(cap_eff_hex: str) -> bool:
  """Whether an effective capability mask may load BPF programs.

  `cap_eff_hex` is the `CapEff:` field of /proc/self/status. CAP_BPF
  (5.8+) or CAP_SYS_ADMIN suffices.
  """
  try:
    mask = int(cap_eff_hex, 16)
  except ValueError:
    return False
  return bool(mask & (1 << _CAP_BPF) or mask & (1 << _CAP_SYS_ADMIN))


_CAP_NET_ADMIN = 12


def can_build_netns() -> bool:
  """Whether this process may create a network namespace and its veths.

  CAP_SYS_ADMIN (unshare/setns) and CAP_NET_ADMIN, read from the
  effective set. uid 0 alone is not enough: container root has neither.
  """
  try:
    mask = int(_effective_caps() or "0", 16)
  except ValueError:
    return False
  need = (1 << _CAP_SYS_ADMIN) | (1 << _CAP_NET_ADMIN)
  return mask & need == need


def _effective_caps() -> str:
  """The CapEff field of this process, or '' when it cannot be read."""
  try:
    with open("/proc/self/status", encoding="utf-8") as f:
      for line in f:
        if line.startswith("CapEff:"):
          return line.split(":", 1)[1].strip()
  except OSError:
    pass
  return ""


def _can_load_bpf() -> bool:
  """Best-effort check for whether we can load a BPF program.

  Reads the effective capabilities rather than the uid. uid 0 used to
  be taken as permission, but root in an unprivileged container -- a
  default `docker run`, a GitHub Actions job container -- has neither
  CAP_BPF nor CAP_SYS_ADMIN, so every load failed with EPERM and 1437
  tests failed where they should have skipped. A skipped oracle is
  reported as skipped; a missing privilege must not read as a bug.
  """
  if caps_allow_bpf(_effective_caps()):
    return True
  try:
    with open(
      "/proc/sys/kernel/unprivileged_bpf_disabled", encoding="utf-8"
    ) as f:
      value = f.read().strip()
  except OSError:
    return False
  return value == "0"


def run(
  c_source: str,
  packet: bytes,
  map_init: dict[str, dict[bytes, bytes]] | None = None,
) -> XdpAction:
  """Compile, load, and run `c_source` against `packet`.

  Returns the XDP action the kernel verifier-accepted program
  produced. Raises BpfUnavailable when this environment can't load
  BPF programs at all (so the runner can skip the oracle cleanly).
  Raises subprocess.CalledProcessError on clang errors and OSError
  on bpf() syscall errors.

  `map_init`, when provided, is a `{map_name: {key_bytes: value_bytes}}`
  dict applied via bpf_map_update_elem after load and before
  BPF_PROG_TEST_RUN. For per-CPU maps the caller should size
  value_bytes as `nr_possible_cpus * per_cpu_value_size`.
  """
  if not _can_load_bpf():
    raise BpfUnavailable(
      "kernel BPF load unavailable: not root and "
      "unprivileged_bpf_disabled is set"
    )

  return run_full(c_source, packet, map_init).action


def run_full(
  c_source: str,
  packet: bytes,
  map_init: dict[str, dict[bytes, bytes]] | None = None,
  counter_slots: int = 0,
  has_log: bool = False,
  netns_setup: list[list[str]] | None = None,
  mark: int | None = None,
  sockets: tuple = (),
) -> RunResult:
  """Compile, load, and run `c_source` against `packet`.

  Returns the XDP action, counter deltas, and log events.

  A tc object that asks the FIB (`bpf_fib_lookup`) is run in a network
  namespace of its own, because under BPF_PROG_TEST_RUN the lookup
  reads the routes of the namespace the run is in: in the caller's, the
  answer would be whatever this machine's routing table says.
  `netns_setup`, commands run inside that namespace before the load,
  builds the routes a test wants; without it the namespace has none,
  and forwarding is off, which is the oracles' world.

  `mark`, for a tc object, is the skb mark the run starts with (the
  stamp a tunnel's decapsulation leaves, § Encapsulation); the mark
  the program left is `RunResult.mark_out`.

  An object that looks a socket up (`looks_sockets_up`) runs in a
  network namespace of its own too, holding only `sockets`, the case's
  `node_sockets` (`node_sockets.seed`): in the caller's, it would find
  whatever sockets this process has open.
  """
  if not _can_load_bpf():
    raise BpfUnavailable(
      "kernel BPF load unavailable: not root and "
      "unprivileged_bpf_disabled is set"
    )
  # The object is read by the loader inside the block; nothing needs
  # the file afterwards, so the temp dir goes with it.
  with compile_c(c_source) as result:
    args = (result.obj_path, packet, map_init or {}, counter_slots,
            has_log, mark)
    if (netns_setup is not None or asks_the_fib(c_source)
        or looks_sockets_up(c_source) or sockets):
      return in_private_netns(_load_and_run, args, netns_setup or [],
                              sockets)
    return _load_and_run(*args)


def asks_the_fib(c_source: str) -> bool:
  """Whether a tc object looks routes up (an XDP object's FIB lookups
  are the topology oracle's, which builds the namespace it runs in)."""
  return 'SEC("tc")' in c_source and "bpf_fib_lookup(" in c_source


def looks_sockets_up(c_source: str) -> bool:
  """Whether an object asks the kernel for a socket (`fwl_svc_sk_held`),
  whose answer is the namespace the run is in."""
  return "bpf_skc_lookup_tcp(" in c_source


def in_private_netns(fn, args: tuple, setup: list[list[str]],
                     sockets: tuple = ()):
  """Run `fn(*args)` in a child process in a new network namespace.

  The child runs each `setup` command first, then makes `sockets`
  (`node_sockets.seed`), which stay open until `fn` returns. Its result
  (or exception) comes back pickled over a pipe; the caller's namespace
  is untouched.
  """
  import pickle
  r, w = os.pipe()
  pid = os.fork()
  if pid == 0:
    try:
      os.close(r)
      os.unshare(os.CLONE_NEWNET)
      for cmd in setup:
        subprocess.run(cmd, check=True, capture_output=True)
      held = node_sockets.seed(sockets)
      out = ("ok", fn(*args))
      for sk in held:
        sk.close()
    except BaseException as exc:  # pylint: disable=broad-except
      out = ("err", RuntimeError(f"in a private netns: {exc!r}"))
    try:
      data = pickle.dumps(out)
    except Exception as exc:  # pylint: disable=broad-except
      data = pickle.dumps(("err", RuntimeError(repr(exc))))
    with os.fdopen(w, "wb") as fh:
      fh.write(data)
    os._exit(0)
  os.close(w)
  with os.fdopen(r, "rb") as fh:
    data = fh.read()
  os.waitpid(pid, 0)
  kind, value = pickle.loads(data)
  if kind == "err":
    raise value
  return value


def run_sequence(
  c_source: str,
  packets: list[bytes],
  map_init: dict[str, dict[bytes, bytes]] | None = None,
  counter_slots: int = 0,
  has_log: bool = False,
  step_map_ops: list | None = None,
  others: list[str] | None = None,
  step_objects: list[int] | None = None,
  shared: frozenset[str] = frozenset(),
  step_cpus: list[int] | None = None,
  l3_hooks: list[str] | None = None,
  sockets: tuple = (),
) -> list[RunResult]:
  """Compile + load `c_source` once and run each packet in order.

  The loaded object — and therefore its `conntrack` map — persists
  across packets, so an allowed NEW packet's created entry is visible
  to a later packet in the same list (v0.4 multi-packet sequences).

  `step_map_ops[i]`, when given, is `(updates, deletes)` written into
  the loaded object's maps before packet `i` runs: `{map: {key: val}}`
  and `{map: [key]}`, optionally followed by `{map: ns}`, maps whose
  entries are first made that much older (`age_map`). That is the
  oracle's model of `fd` changing a table between two packets on a
  running box, and it is applied to the same loaded object, so a
  program that baked the table in at load cannot pass a case that
  changes it.

  `others` are more objects of the same zone -- its other hook's -- and
  `step_objects[i]` the one packet `i` runs through: 0 is `c_source`'s,
  1 the first of `others`. Each later object is loaded onto the first
  one's maps whose names are in `shared`, as `fd` loads a zone's two
  objects onto one pinned map of each such name, so state one program
  writes is what the other reads.

  `step_cpus[i]`, when given, is the CPU packet `i` runs on, counted
  within the CPUs this process may run on (0 the first of them). XDP's
  BPF_PROG_TEST_RUN refuses BPF_F_TEST_RUN_ON_CPU, and runs on the
  calling thread's CPU, so the thread is moved there before the run:
  the only way a sequence can meet a per-CPU map's other copies, which
  is what tells a budget kept per CPU from one kept for every CPU.
  Raises BpfUnavailable when the process may not run on that many.

  `l3_hooks`, when given, is the hook of each object (`c_source`'s, then
  `others`') of an L3 device's zone (FWL_V04_SPEC.md § L3 devices):
  the objects are attached to a TUN device in a private network
  namespace (`l3_oracle.Device`) and each packet, its IP datagram, runs
  through the kernel there instead of BPF_PROG_TEST_RUN, which shows a
  tc program nothing but Ethernet frames.

  `sockets`, and an object that looks sockets up, as in `run_full`.
  """
  if not _can_load_bpf():
    raise BpfUnavailable(
      "kernel BPF load unavailable: not root and "
      "unprivileged_bpf_disabled is set"
    )
  if l3_hooks and not can_build_netns():
    raise BpfUnavailable(
      "an L3 device's case runs on a TUN device in a network namespace "
      "of its own, which this process may not make")
  real_cpus = _step_cpus(step_cpus)
  sources = [c_source, *(others or ())]
  with contextlib.ExitStack() as stack, pinned_to_one_cpu():
    paths = [stack.enter_context(compile_c(src)).obj_path
             for src in sources]
    args = (paths, packets, map_init or {}, counter_slots, has_log,
            step_map_ops, None, step_objects, shared, real_cpus, l3_hooks)
    # As `run_full`: a FIB lookup reads the namespace the run is in; and
    # an L3 device is made in one of the run's own.
    if l3_hooks or sockets or any(
        asks_the_fib(src) or looks_sockets_up(src) for src in sources):
      return in_private_netns(_load_and_run_seq, args, [], sockets)
    return _load_and_run_seq(*args)


def _step_cpus(step_cpus: list[int] | None) -> list[int] | None:
  """The real CPU numbers of a sequence's `step_cpus` (see run_sequence).

  None when no step names one. Each index is taken within the CPUs this
  process may run on, in ascending order.
  """
  if not step_cpus or not any(step_cpus):
    return None
  allowed = sorted(os.sched_getaffinity(0))
  need = max(step_cpus) + 1
  if need > len(allowed):
    raise BpfUnavailable(
      f"the sequence runs on {need} CPUs and this process may run on "
      f"{len(allowed)}")
  return [allowed[c] for c in step_cpus]


@contextlib.contextmanager
def pinned_to_one_cpu():
  """Run the enclosed block on a single CPU, then restore the mask.

  BPF_PROG_TEST_RUN executes on whichever CPU the calling thread is on.
  A sequence that steps a PERCPU map -- the rate_limit buckets -- and
  migrates between steps splits one budget across several CPUs' copies,
  so `rate_limit(5)` lets the sixth packet through and the case fails
  for a reason that has nothing to do with the program. That was
  finding/2026-08-17-rl_climb_per_dst_ip_..., and it flaked the corpus.
  Pinning makes every step of a sequence see the same per-CPU slot,
  which is what the interpreter's single counter models.
  """
  try:
    before = os.sched_getaffinity(0)
  except (AttributeError, OSError):
    yield
    return
  cpu = min(before)
  os.sched_setaffinity(0, {cpu})
  try:
    yield
  finally:
    os.sched_setaffinity(0, before)


def run_on_cpu(cpu: int) -> None:
  """Move the calling thread to `cpu` alone, before a test run.

  `sched_setaffinity` of the calling thread migrates it before it
  returns, so the BPF_PROG_TEST_RUN that follows executes there. A
  seam: the planted-defect tests replace it with one that stays put.
  """
  os.sched_setaffinity(0, {cpu})


def num_possible_cpus() -> int:
  """Return the kernel's nr_cpus_possible (per-CPU map sizing key).

  Reads /sys/devices/system/cpu/possible (e.g. "0-3") rather than
  taking online cpu count — per-CPU BPF maps allocate by *possible*
  not online.
  """
  with open("/sys/devices/system/cpu/possible", encoding="utf-8") as f:
    text = f.read().strip()
  count = 0
  for part in text.split(","):
    if "-" in part:
      lo, hi = part.split("-")
      count += int(hi) - int(lo) + 1
    else:
      count += 1
  return count


def _open_libbpf():
  """Load libbpf and bind the ctypes signatures the runner uses."""
  try:
    libbpf = ctypes.CDLL("libbpf.so.1", use_errno=True)
  except OSError as exc:
    raise BpfUnavailable(f"cannot load libbpf: {exc}") from exc
  _bind_libbpf_signatures(libbpf)
  return libbpf


def _bind_libbpf_signatures(libbpf) -> None:
  """Set restype/argtypes on the libbpf entry points the runner calls."""
  libbpf.bpf_object__open_file.restype = ctypes.c_void_p
  libbpf.bpf_object__open_file.argtypes = [
    ctypes.c_char_p, ctypes.c_void_p
  ]
  libbpf.bpf_object__load.restype = ctypes.c_int
  libbpf.bpf_object__load.argtypes = [ctypes.c_void_p]
  libbpf.bpf_object__close.restype = None
  libbpf.bpf_object__close.argtypes = [ctypes.c_void_p]
  libbpf.bpf_object__find_program_by_name.restype = ctypes.c_void_p
  libbpf.bpf_object__find_program_by_name.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p
  ]
  libbpf.bpf_program__fd.restype = ctypes.c_int
  libbpf.bpf_program__fd.argtypes = [ctypes.c_void_p]
  libbpf.bpf_program__type.restype = ctypes.c_int
  libbpf.bpf_program__type.argtypes = [ctypes.c_void_p]
  libbpf.bpf_object__find_map_by_name.restype = ctypes.c_void_p
  libbpf.bpf_object__find_map_by_name.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p
  ]
  libbpf.bpf_map__fd.restype = ctypes.c_int
  libbpf.bpf_map__fd.argtypes = [ctypes.c_void_p]
  libbpf.bpf_map__reuse_fd.restype = ctypes.c_int
  libbpf.bpf_map__reuse_fd.argtypes = [ctypes.c_void_p, ctypes.c_int]
  libbpf.bpf_map_update_elem.restype = ctypes.c_int
  libbpf.bpf_map_update_elem.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64
  ]
  libbpf.bpf_map_delete_elem.restype = ctypes.c_int
  libbpf.bpf_map_delete_elem.argtypes = [ctypes.c_int, ctypes.c_void_p]
  libbpf.bpf_map_lookup_elem.restype = ctypes.c_int
  libbpf.bpf_map_lookup_elem.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p
  ]
  libbpf.bpf_map_get_next_key.restype = ctypes.c_int
  libbpf.bpf_map_get_next_key.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p
  ]
  libbpf.bpf_map__key_size.restype = ctypes.c_uint32
  libbpf.bpf_map__key_size.argtypes = [ctypes.c_void_p]
  libbpf.bpf_map__value_size.restype = ctypes.c_uint32
  libbpf.bpf_map__value_size.argtypes = [ctypes.c_void_p]
  libbpf.ring_buffer__new.restype = ctypes.c_void_p
  libbpf.ring_buffer__new.argtypes = [
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
    ctypes.c_void_p,
  ]
  libbpf.ring_buffer__consume.restype = ctypes.c_int
  libbpf.ring_buffer__consume.argtypes = [ctypes.c_void_p]
  libbpf.ring_buffer__free.restype = None
  libbpf.ring_buffer__free.argtypes = [ctypes.c_void_p]


def _load_and_run(
  obj_path: Path,
  packet: bytes,
  map_init: dict[str, dict[bytes, bytes]],
  counter_slots: int = 0,
  has_log: bool = False,
  mark: int | None = None,
) -> RunResult:
  """Load `obj_path` via libbpf and BPF_PROG_RUN against `packet`."""
  results = _load_and_run_seq(
    obj_path, [packet], map_init, counter_slots, has_log, mark=mark
  )
  return results[0]


def _open_onto(libbpf, path: Path, first, shared: frozenset[str]):
  """Open the object at `path` and load it, its maps named in `shared`
  reusing the ones `first` (a loaded object, or None) holds."""
  obj = libbpf.bpf_object__open_file(str(path).encode("utf-8"), None)
  if not obj:
    raise OSError(ctypes.get_errno(), "bpf_object__open_file failed")
  if first is not None:
    for name in sorted(shared):
      mine = libbpf.bpf_object__find_map_by_name(obj, name.encode())
      theirs = libbpf.bpf_object__find_map_by_name(first, name.encode())
      if mine and theirs and libbpf.bpf_map__reuse_fd(
          mine, libbpf.bpf_map__fd(theirs)) != 0:
        libbpf.bpf_object__close(obj)
        raise OSError(ctypes.get_errno(),
                      f"bpf_map__reuse_fd failed on {name}")
  if libbpf.bpf_object__load(obj) != 0:
    err = ctypes.get_errno()
    libbpf.bpf_object__close(obj)
    raise OSError(err, "bpf_object__load failed")
  return obj


def _load_and_run_seq(
  obj_path: Path | list[Path],
  packets: list[bytes],
  map_init: dict[str, dict[bytes, bytes]],
  counter_slots: int = 0,
  has_log: bool = False,
  step_map_ops: list | None = None,
  mark: int | None = None,
  step_objects: list[int] | None = None,
  shared: frozenset[str] = frozenset(),
  step_cpus: list[int] | None = None,
  l3_hooks: list[str] | None = None,
) -> list[RunResult]:
  """Load `obj_path` once and BPF_PROG_RUN each packet in order.

  Map state (notably the `conntrack` map) persists across runs in the
  same loaded object, so a multi-packet conntrack sequence — first
  packet creates an entry, a later packet matches it — is exercised
  end to end. Counter deltas and log events are read after each run,
  so each step's RunResult reports only that step's side effects.

  `obj_path` may be a list: the objects of one zone, the later ones
  loaded onto the first one's `shared` maps, and packet `i` run through
  object `step_objects[i]` (0 when not given), on CPU `step_cpus[i]`
  (a real CPU number; the caller's affinity when not given).
  """
  libbpf = _open_libbpf()
  paths = obj_path if isinstance(obj_path, list) else [obj_path]
  objs: list = []
  rb = None
  drop_rb = None
  flow_rb = None
  device = None
  try:
    for path in paths:
      objs.append(_open_onto(libbpf, path, objs[0] if objs else None,
                             shared))
    obj = objs[0]

    def has(o, map_name):
      return bool(libbpf.bpf_object__find_map_by_name(
        o, map_name.encode("utf-8")))

    for map_name, entries in map_init.items():
      # A map only a later object declares (a table only the zone's
      # other block reads) is seeded there; one no object declares is
      # still the error it always was, unless the seed is empty (another
      # zone's Services selection map with no backend in the case: no
      # entry to write, wherever the map is).
      if not entries and not any(has(o, map_name) for o in objs):
        continue
      if has(obj, map_name) or not any(has(o, map_name) for o in objs):
        _populate_map(libbpf, obj, map_name, entries)
    # A later object's own maps -- those it does not share -- are
    # seeded as the first one's are, where it has them.
    for other in objs[1:]:
      for map_name, entries in map_init.items():
        if map_name not in shared and has(other, map_name):
          _populate_map(libbpf, other, map_name, entries)

    # v0.4 § 6.6: a split object has no `fwl_prog` — it holds N
    # `fwl_stage_i` programs chained through the `fwl_stages` prog_array.
    # Populate that array with the stage fds and enter at stage 0, so
    # BPF_PROG_TEST_RUN drives the whole tail-call pipeline exactly as
    # the daemon would after wiring the prog_array at load.
    entries_of = [_resolve_entry_prog(libbpf, o) for o in objs]
    if l3_hooks:
      from fwl import l3_oracle  # pylint: disable=import-outside-toplevel
      device = l3_oracle.Device()
      for (fd, _t), hook in zip(entries_of, l3_hooks):
        device.attach(libbpf, fd, hook)

    results: list[RunResult] = []
    # `fwl_counters` is cumulative across the whole loaded object, so a
    # per-step delta is a difference of two readings. Reporting the raw
    # total made step N of a sequence claim every increment since step
    # 0 — matching the interpreter only on the first step, and only
    # ever compared once a sequence step's `counter_changes` was
    # actually checked (it was accepted and ignored until then).
    # Each object's own counters; every other tally below is a SHARED
    # map, one for all the objects.
    prev_counts: list[dict[int, int]] = [{} for _ in objs]
    prev_guard = read_percpu_slots(libbpf, obj, b"fwl_ep_guard")
    prev_svc = read_percpu_slots(libbpf, obj, b"fwl_svc_stats")
    prev_masq = read_percpu_slots(libbpf, obj, b"fwl_masq_stats")
    # Only a zone's ingress object declares it: read where it is.
    prev_dsr = read_percpu_slots(
      libbpf, _holder(libbpf, obj, objs, "fwl_dsr_stats"), b"fwl_dsr_stats")
    prev_tun = read_percpu_slots(libbpf, obj, b"fwl_tun_stats")
    prev_drop = read_percpu_slots(libbpf, obj, b"fwl_drop_stats")
    drop_events: list[DropEvent] = []
    drop_errors: list[str] = []
    drop_policies: list[int] = []
    prev_flow = read_percpu_slots(libbpf, obj, b"fwl_flow_stats")
    flow_records: list[FlowRecord] = []
    flow_errors: list[str] = []
    flow_policies: list[int] = []
    # Each object's own verdict counters, as its `fwl_counters` are.
    prev_verdicts: dict[int, dict] = {
      n: read_verdicts(libbpf, o) for n, o in enumerate(objs)}
    for i, packet in enumerate(packets):
      at = step_objects[i] if step_objects else 0
      obj = objs[at]
      prog_fd, prog_type = entries_of[at]
      prev_totals = prev_counts[at]
      if step_map_ops and i < len(step_map_ops) and step_map_ops[i]:
        updates, deletes = step_map_ops[i][:2]
        ages = step_map_ops[i][2] if len(step_map_ops[i]) > 2 else {}
        for map_name, ns in ages.items():
          age_map(libbpf, obj, map_name, ns)
        # A write to a map this step's object lacks goes to the object
        # that has it: `fd` writes the bundle's map, whichever program
        # reads it.
        for map_name, entries in updates.items():
          _populate_map(libbpf, _holder(libbpf, obj, objs, map_name),
                        map_name, entries)
        for map_name, keys in deletes.items():
          _delete_from_map(libbpf, _holder(libbpf, obj, objs, map_name),
                           map_name, keys)
      log_events: list[LogEvent] = []
      abi_errors: list[str] = []
      rb = _setup_ring_buffer(
        libbpf, obj, log_events, abi_errors
      ) if has_log else None
      if drop_rb is None:
        drop_rb = _setup_drop_ring(libbpf, obj, drop_events, drop_errors,
                                   drop_policies)
      del drop_events[:]
      del drop_policies[:]
      if flow_rb is None:
        flow_rb = _setup_flow_ring(libbpf, obj, flow_records, flow_errors,
                                   flow_policies)
      del flow_records[:]
      del flow_policies[:]
      mark_out = None
      if step_cpus is not None:
        run_on_cpu(step_cpus[i])
      if device is not None:
        got = device.run(l3_oracle.ip_packet(packet), l3_hooks[at],
                         mark or 0)
        action = got.action
        out_packet = packet[:14] + got.output if got.output else b""
      elif mark is not None:
        action, out_packet, mark_out = bpf_prog_test_run_mark(
          prog_fd, packet, mark)
      else:
        action, out_packet = _bpf_prog_test_run_out(
          prog_fd, packet, prog_type)
      if rb:
        libbpf.ring_buffer__consume(rb)
        libbpf.ring_buffer__free(rb)
        rb = None
      if abi_errors:
        raise RuntimeError(
          "fwl_log_events record rejected: " + abi_errors[0]
        )
      if drop_rb:
        libbpf.ring_buffer__consume(drop_rb)
      if drop_errors:
        raise RuntimeError(
          "fwl_drop_events record rejected: " + drop_errors[0])
      drop = read_percpu_slots(libbpf, obj, b"fwl_drop_stats")
      drop_deltas = {k: v - prev_drop.get(k, 0) for k, v in drop.items()
                     if v - prev_drop.get(k, 0)}
      prev_drop = drop
      if flow_rb:
        libbpf.ring_buffer__consume(flow_rb)
      if flow_errors:
        raise RuntimeError(
          "fwl_flow_events record rejected: " + flow_errors[0])
      flow = read_percpu_slots(libbpf, obj, b"fwl_flow_stats")
      flow_deltas = {k: v - prev_flow.get(k, 0) for k, v in flow.items()
                     if v - prev_flow.get(k, 0)}
      prev_flow = flow
      verdicts = read_verdicts(libbpf, obj)
      before = prev_verdicts.get(at, {})
      verdict_deltas = {}
      for name, row in verdicts.items():
        was = before.get(name, {})
        moved = {k: v - was.get(k, 0) for k, v in row.items()}
        if any(moved.values()):
          verdict_deltas[name] = moved
      prev_verdicts[at] = verdicts

      counter_deltas: dict[int, int] = {}
      if counter_slots > 0:
        totals = _read_counter_totals(libbpf, obj, counter_slots)
        for slot in set(totals) | set(prev_totals):
          delta = totals.get(slot, 0) - prev_totals.get(slot, 0)
          if delta:
            counter_deltas[slot] = delta
        prev_counts[at] = totals
      guard = read_percpu_slots(libbpf, obj, b"fwl_ep_guard")
      guard_deltas = {k: v - prev_guard.get(k, 0) for k, v in guard.items()
                      if v - prev_guard.get(k, 0)}
      prev_guard = guard
      svc = read_percpu_slots(libbpf, obj, b"fwl_svc_stats")
      svc_deltas = {k: v - prev_svc.get(k, 0) for k, v in svc.items()
                    if v - prev_svc.get(k, 0)}
      prev_svc = svc
      flows = {}
      for name in (b"fwl_svc_fwd", b"fwl_svc_rev", b"fwl_svc6_fwd",
                   b"fwl_svc6_rev", b"fwl_svc_aff", b"fwl_svc6_aff",
                   b"fwl_svc_life", b"fwl_svc6_life", b"fwl_svc_port",
                   b"fwl_svc6_port"):
        dump = dump_map(libbpf, obj, name)
        if dump is not None:
          flows[name.decode()] = dump
      masq = read_percpu_slots(libbpf, obj, b"fwl_masq_stats")
      masq_deltas = {k: v - prev_masq.get(k, 0) for k, v in masq.items()
                     if v - prev_masq.get(k, 0)}
      prev_masq = masq
      dsr = read_percpu_slots(
        libbpf, _holder(libbpf, obj, objs, "fwl_dsr_stats"),
        b"fwl_dsr_stats")
      dsr_deltas = {k: v - prev_dsr.get(k, 0) for k, v in dsr.items()
                    if v - prev_dsr.get(k, 0)}
      prev_dsr = dsr
      tun = read_percpu_slots(libbpf, obj, b"fwl_tun_stats")
      tun_deltas = {k: v - prev_tun.get(k, 0) for k, v in tun.items()
                    if v - prev_tun.get(k, 0)}
      prev_tun = tun
      nat_maps = {}
      if masq:
        for name in (b"fwl_nat", b"conntrack", b"fwl_nat6",
                     b"conntrack6"):
          dump = dump_map(libbpf, obj, name)
          if dump is not None:
            nat_maps[name.decode()] = dump
      else:
        # The XDP NAT's mappings, for a case that asserts them.
        dump = dump_map(libbpf, _holder(libbpf, obj, objs, "fwl_nat"),
                        b"fwl_nat")
        if dump is not None:
          nat_maps["fwl_nat"] = dump
      ct_maps = {}
      for name in (b"conntrack", b"conntrack6"):
        dump = dump_map(
          libbpf, _holder(libbpf, obj, objs, name.decode()), name)
        if dump is not None:
          ct_maps[name.decode()] = dump
      results.append(RunResult(
        action=action,
        counter_deltas=counter_deltas,
        log_events=log_events,
        output_packet=out_packet,
        guard_deltas=guard_deltas,
        service_deltas=svc_deltas,
        service_flows=flows,
        masq_deltas=masq_deltas,
        dsr_deltas=dsr_deltas,
        nat_maps=nat_maps,
        ct_maps=ct_maps,
        tunnel_deltas=tun_deltas,
        mark_out=mark_out,
        drop_events=list(drop_events),
        drop_deltas=drop_deltas,
        drop_policy_ids=list(drop_policies),
        flow_records=list(flow_records),
        flow_deltas=flow_deltas,
        flow_policy_ids=list(flow_policies),
        verdict_deltas=verdict_deltas,
      ))
    return results
  finally:
    if device is not None:
      device.close()
    if rb:
      libbpf.ring_buffer__free(rb)
    if drop_rb:
      libbpf.ring_buffer__free(drop_rb)
    if flow_rb:
      libbpf.ring_buffer__free(flow_rb)
    for o in reversed(objs):
      libbpf.bpf_object__close(o)


# The entry program of a single-program object, by kind: `fwl_prog` for
# XDP, and one name per tc hook (IV-A4). An object holds exactly one.
_ENTRY_PROGRAMS = (b"fwl_prog", b"fwl_tc_ingress", b"fwl_tc_egress",
                   b"fwl_xdp_accel", b"fwl_egress_ct")

# enum bpf_prog_type, from <linux/bpf.h>.
BPF_PROG_TYPE_SCHED_CLS = 3
BPF_PROG_TYPE_XDP = 6

# The ifindex a tc program sees under BPF_PROG_TEST_RUN when the run
# names no context: the kernel builds the skb on the namespace's
# loopback device, which is always ifindex 1. It is the key the BPF
# oracle writes a case's `endpoint_ident` under in `fwl_endpoints` --
# the same place `fd` writes the identity of a real endpoint, keyed by
# its veth's ifindex.
TC_TEST_IFINDEX = 1
# The same interface, for the endpoint address maps a source check reads
# (`endpoint_addrs`). A name of its own so that the vacuity test that
# moves the IDENTITY to the wrong ifindex moves only the identity: with
# both moved, the source check would drop the case's packet and hide
# the defect it plants.
TC_TEST_ADDR_IFINDEX = TC_TEST_IFINDEX


def _resolve_entry_prog(libbpf, obj) -> tuple[int, int]:
  """Return (fd, prog type) of the program to run, wiring a split pipeline.

  For a single-program object, that is `fwl_prog` (XDP) or the tc
  entry. For a v0.4 § 6.6 split object, it is `fwl_stage_0` after every
  `fwl_stage_i` fd has been written into the `fwl_stages` prog_array
  (index i -> stage i's fd), which is what makes the
  `bpf_tail_call(ctx, &fwl_stages, i)` hops resolve. The type is the
  one libbpf loaded the program as, read back rather than assumed: it
  is what decides how the kernel's return code is read.
  """
  stages_map = libbpf.bpf_object__find_map_by_name(obj, b"fwl_stages")
  if not stages_map:
    for name in _ENTRY_PROGRAMS:
      prog = libbpf.bpf_object__find_program_by_name(obj, name)
      if prog:
        return (libbpf.bpf_program__fd(prog),
                libbpf.bpf_program__type(prog))
    raise RuntimeError("BPF program 'fwl_prog' not found in object")

  arr_fd = libbpf.bpf_map__fd(stages_map)
  entry_fd = None
  entry_type = BPF_PROG_TYPE_XDP
  i = 0
  while True:
    prog = libbpf.bpf_object__find_program_by_name(
      obj, f"fwl_stage_{i}".encode("utf-8")
    )
    if not prog:
      break
    fd = libbpf.bpf_program__fd(prog)
    if i == 0:
      entry_fd = fd
      entry_type = libbpf.bpf_program__type(prog)
    key = struct.pack("<I", i)
    val = struct.pack("<i", fd)
    key_buf = (ctypes.c_ubyte * 4).from_buffer_copy(key)
    val_buf = (ctypes.c_ubyte * 4).from_buffer_copy(val)
    rc = libbpf.bpf_map_update_elem(arr_fd, key_buf, val_buf, 0)
    if rc != 0:
      err = ctypes.get_errno()
      raise OSError(err, f"prog_array update failed at stage {i}")
    i += 1
  if entry_fd is None:
    raise RuntimeError("split object has no 'fwl_stage_0' program")
  return entry_fd, entry_type


def _populate_map(
  libbpf, obj, map_name: str, entries: dict[bytes, bytes]
) -> None:
  """Write `entries` into the named BPF map via bpf_map_update_elem."""
  bpf_map = libbpf.bpf_object__find_map_by_name(
    obj, map_name.encode("utf-8")
  )
  if not bpf_map:
    raise RuntimeError(
      f"BPF map '{map_name}' not found in object"
    )
  fd = libbpf.bpf_map__fd(bpf_map)
  for key, value in entries.items():
    key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    val_buf = (ctypes.c_ubyte * len(value)).from_buffer_copy(value)
    BPF_ANY = 0
    rc = libbpf.bpf_map_update_elem(fd, key_buf, val_buf, BPF_ANY)
    if rc != 0:
      err = ctypes.get_errno()
      raise OSError(
        err,
        f"bpf_map_update_elem failed on {map_name}: errno={err}",
      )


def _delete_from_map(libbpf, obj, map_name: str, keys: list[bytes]) -> None:
  """Delete `keys` from the named map; an absent key is not an error.

  Absent is not an error because `fd`'s `table del` reports an entry
  that is not there rather than refusing it, and this models that verb.
  """
  bpf_map = libbpf.bpf_object__find_map_by_name(
    obj, map_name.encode("utf-8")
  )
  if not bpf_map:
    raise RuntimeError(f"BPF map '{map_name}' not found in object")
  fd = libbpf.bpf_map__fd(bpf_map)
  for key in keys:
    key_buf = (ctypes.c_ubyte * len(key)).from_buffer_copy(key)
    rc = libbpf.bpf_map_delete_elem(fd, key_buf)
    if rc != 0:
      err = ctypes.get_errno()
      if err != errno.ENOENT:
        raise OSError(
          err, f"bpf_map_delete_elem failed on {map_name}: errno={err}"
        )


_PROTO_NUM_TO_STR = {6: "tcp", 17: "udp", 1: "icmp"}


def _u32_to_ip(val: int) -> str:
  """Convert a host-byte-order u32 to dotted-quad string."""
  return (f"{(val >> 24) & 0xFF}.{(val >> 16) & 0xFF}."
          f"{(val >> 8) & 0xFF}.{val & 0xFF}")


_RING_BUFFER_SAMPLE_FN = ctypes.CFUNCTYPE(
  ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p,
  ctypes.c_size_t,
)


def _setup_ring_buffer(libbpf, obj, log_events, abi_errors):
  """Set up a ring buffer consumer for fwl_log_events.

  `abi_errors` collects records the shared `log_abi` decoder rejects.
  A ctypes callback cannot usefully raise — the exception would be
  swallowed inside libbpf's poll loop — so the failure is carried out
  and raised by the caller, which is what turns a layout mismatch into
  a test error instead of a silently short event list.
  """
  bpf_map = libbpf.bpf_object__find_map_by_name(
    obj, b"fwl_log_events"
  )
  if not bpf_map:
    return None
  fd = libbpf.bpf_map__fd(bpf_map)

  @_RING_BUFFER_SAMPLE_FN
  def callback(ctx, data, size):
    raw = ctypes.string_at(data, min(size, log_abi.SIZE))
    try:
      ev = log_abi.decode(raw)
    except log_abi.LogAbiError as exc:
      abi_errors.append(str(exc))
      return 0
    log_events.append(LogEvent(
      zone_id=ev["zone_id"],
      rule_index=ev["rule_index"],
      proto=_PROTO_NUM_TO_STR.get(ev["proto"], str(ev["proto"])),
      src_ip=_u32_to_ip(ev["src_ip"]),
      dst_ip=_u32_to_ip(ev["dst_ip"]),
      src_port=ev["src_port"],
      dst_port=ev["dst_port"],
      syn=bool(ev["flags"] & 0x01),
      ack=bool(ev["flags"] & 0x02),
    ))
    return 0

  _setup_ring_buffer._active_cb = callback  # type: ignore[attr-defined]
  rb = libbpf.ring_buffer__new(fd, callback, None, None)
  if not rb:
    return None
  return rb


def _setup_drop_ring(libbpf, obj, events, errors, policies=None):
  """A ring buffer consumer for `fwl_drop_events`, or None when the
  object has none. Records the shared `drop_abi` decoder rejects are
  collected in `errors` and raised by the caller, as for the log ring.
  A record's zone is its id, `0x%08X`: the runner resolves it through
  the compilation's own table, as it does a log event's. Each record's
  policy id goes to `policies`, in the same order, when given."""
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, b"fwl_drop_events")
  if not bpf_map:
    return None
  fd = libbpf.bpf_map__fd(bpf_map)

  @_RING_BUFFER_SAMPLE_FN
  def callback(ctx, data, size):
    raw = ctypes.string_at(data, min(size, drop_abi.SIZE))
    try:
      ev = drop_abi.decode(raw)
    except drop_abi.DropAbiError as exc:
      errors.append(str(exc))
      return 0
    rule = ev["rule_index"]
    if policies is not None:
      policies.append(ev["policy_id"])
    events.append(DropEvent(
      zone=f"0x{ev['zone_id']:08X}",
      hook=drop_abi.HOOK_NAMES.get(ev["hook"], str(ev["hook"])),
      rule="default" if rule == drop_abi.RULE_DEFAULT else rule,
      family=ev["family"],
      proto=drop_abi.proto_name(ev["proto"]) if ev["family"] else "0",
      src=ev["src"], dst=ev["dst"],
      src_port=ev["src_port"], dst_port=ev["dst_port"],
      tcp_flags=drop_abi.tcp_flag_names(ev["tcp_flags"]),
    ))
    return 0

  _setup_drop_ring._active_cb = callback  # type: ignore[attr-defined]
  rb = libbpf.ring_buffer__new(fd, callback, None, None)
  return rb or None


def _setup_flow_ring(libbpf, obj, records, errors, policies=None):
  """A ring buffer consumer for `fwl_flow_events`, or None when the
  object has none; as `_setup_drop_ring`, with the shared `flow_abi`
  decoder."""
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, b"fwl_flow_events")
  if not bpf_map:
    return None
  fd = libbpf.bpf_map__fd(bpf_map)

  @_RING_BUFFER_SAMPLE_FN
  def callback(ctx, data, size):
    raw = ctypes.string_at(data, min(size, flow_abi.SIZE))
    try:
      ev = flow_abi.decode(raw)
    except flow_abi.FlowAbiError as exc:
      errors.append(str(exc))
      return 0
    rule = ev["rule_index"]
    if policies is not None:
      policies.append(ev["policy_id"])
    records.append(FlowRecord(
      zone=f"0x{ev['zone_id']:08X}",
      hook=flow_abi.HOOK_NAMES.get(ev["hook"], str(ev["hook"])),
      rule="default" if rule == flow_abi.RULE_DEFAULT else rule,
      family=ev["family"],
      proto=flow_abi.proto_name(ev["proto"]) if ev["family"] else "0",
      src=ev["src"], dst=ev["dst"],
      src_port=ev["src_port"], dst_port=ev["dst_port"],
      service=ev["service"],
    ))
    return 0

  _setup_flow_ring._active_cb = callback  # type: ignore[attr-defined]
  rb = libbpf.ring_buffer__new(fd, callback, None, None)
  return rb or None


def read_percpu_slots(libbpf, obj, name: bytes,
                      max_slots: int = 64) -> dict[int, int]:
  """A per-CPU u64 array's every slot, summed across CPUs; {} if absent.

  Totals since the object was loaded; a caller wanting one run's
  effect subtracts the reading before it.
  """
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, name)
  if not bpf_map:
    return {}
  fd = libbpf.bpf_map__fd(bpf_map)
  try:
    nr_cpus = num_possible_cpus()
  except OSError:
    nr_cpus = 1
  totals: dict[int, int] = {}
  for slot in range(max_slots):
    key = ctypes.c_uint32(slot)
    buf = (ctypes.c_ubyte * (8 * nr_cpus))()
    if libbpf.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) != 0:
      break
    totals[slot] = sum(struct.unpack_from(f"<{nr_cpus}Q", bytes(buf)))
  return totals


def read_verdicts(libbpf, obj) -> dict[str, dict[str, int]]:
  """An object's verdict counters (`fwl_verdicts`), by verdict name,
  each summed across CPUs; {} if the object counts none. Totals since
  the object was loaded."""
  bpf_map = libbpf.bpf_object__find_map_by_name(
    obj, verdict_abi.MAP.encode())
  if not bpf_map:
    return {}
  fd = libbpf.bpf_map__fd(bpf_map)
  try:
    nr_cpus = num_possible_cpus()
  except OSError:
    nr_cpus = 1
  rows: list[bytes] = []
  for slot in range(len(verdict_abi.VERDICTS)):
    key = ctypes.c_uint32(slot)
    buf = (ctypes.c_ubyte * (verdict_abi.ROW_SIZE * nr_cpus))()
    if libbpf.bpf_map_lookup_elem(fd, ctypes.byref(key), buf) != 0:
      break
    rows.append(bytes(buf))
  return verdict_abi.decode_rows(rows)


def dump_map(libbpf, obj, name: bytes) -> dict[bytes, bytes] | None:
  """Every entry of a (non-per-CPU) hash map; None if the object has
  no map of that name."""
  bpf_map = libbpf.bpf_object__find_map_by_name(obj, name)
  if not bpf_map:
    return None
  fd = libbpf.bpf_map__fd(bpf_map)
  ksz = libbpf.bpf_map__key_size(bpf_map)
  vsz = libbpf.bpf_map__value_size(bpf_map)
  out: dict[bytes, bytes] = {}
  key = None
  nxt = (ctypes.c_ubyte * ksz)()
  while libbpf.bpf_map_get_next_key(fd, key, nxt) == 0:
    val = (ctypes.c_ubyte * vsz)()
    if libbpf.bpf_map_lookup_elem(fd, nxt, val) == 0:
      out[bytes(nxt)] = bytes(val)
    key = (ctypes.c_ubyte * ksz).from_buffer_copy(bytes(nxt))
  return out


def _holder(libbpf, obj, objs, map_name: str):
  """`obj` if it declares `map_name`, else the first of `objs` that
  does, else `obj` (whose missing map is then the error it was)."""
  key = map_name.encode("utf-8")
  if libbpf.bpf_object__find_map_by_name(obj, key):
    return obj
  for o in objs:
    if libbpf.bpf_object__find_map_by_name(o, key):
      return o
  return obj


def age_map(libbpf, obj, name, ns: int) -> None:
  """Make every entry of map `name` `ns` nanoseconds older.

  The entry's value starts with its `__u64` last-seen timestamp (the
  affinity maps, `fwl_svc_aff` / `fwl_svc6_aff`), which is moved back,
  never below 0. The oracles cannot move the program's clock, so this
  is how time passes between two steps. A map the object lacks is left
  alone. Raises ClockBeforeBoot when an entry would have to go before
  boot (`aged_value`).
  """
  key_name = name if isinstance(name, bytes) else name.encode()
  dump = dump_map(libbpf, obj, key_name)
  if not dump:
    return
  aged = {k: aged_value(v, ns) for k, v in dump.items()}
  _populate_map(libbpf, obj, key_name.decode(), aged)


def aged_value(value: bytes, ns: int, now_ns: int | None = None) -> bytes:
  """`value`, whose first 8 bytes are a `bpf_ktime_get_ns` timestamp,
  made `ns` older. An unset timestamp (0) stays 0; one that would go
  below 0 cannot be written, as the entry would then read younger than
  asked, and raises ClockBeforeBoot."""
  seen = int.from_bytes(value[:8], sys.byteorder)
  if 0 < seen < ns:
    now = time.monotonic_ns() if now_ns is None else now_ns
    raise ClockBeforeBoot(before_boot(ns + now - seen, now))
  return max(0, seen - ns).to_bytes(8, sys.byteorder) + value[8:]


def _read_counter_totals(
  libbpf, obj, n_slots: int
) -> dict[int, int]:
  """Read fwl_counters per-CPU array and sum across CPUs.

  ABSOLUTE totals since the object was loaded, not per-run deltas.
  Callers running more than one packet against one loaded object must
  subtract the previous reading themselves — see `_load_and_run_seq`,
  where not doing so made every step of a sequence report the running
  total while the interpreter reported that step alone.
  """
  bpf_map = libbpf.bpf_object__find_map_by_name(
    obj, b"fwl_counters"
  )
  if not bpf_map:
    return {}
  fd = libbpf.bpf_map__fd(bpf_map)
  try:
    nr_cpus = num_possible_cpus()
  except OSError:
    nr_cpus = 1
  val_size = 8 * nr_cpus
  totals: dict[int, int] = {}
  for slot in range(n_slots):
    key = (ctypes.c_uint32)(slot)
    val_buf = (ctypes.c_ubyte * val_size)()
    rc = libbpf.bpf_map_lookup_elem(
      fd, ctypes.byref(key), val_buf
    )
    if rc != 0:
      continue
    total = 0
    for cpu in range(nr_cpus):
      offset = cpu * 8
      cpu_val = struct.unpack_from(
        "<Q", bytes(val_buf), offset
      )
      total += cpu_val[0]
    if total != 0:
      totals[slot] = total
  return totals


# union bpf_attr layout for BPF_PROG_TEST_RUN — minimal fields
# we use. The full union is much larger; padding is added so the
# kernel reads the right offsets regardless of which arm a given
# kernel header version uses.
class _BpfAttrTestRun(ctypes.Structure):
  """The test_run arm of union bpf_attr.

  Field layout taken from include/uapi/linux/bpf.h (kernel 5.x+).
  Padding at the end ensures we hand the kernel a buffer at least as
  large as the largest arm of the union.
  """
  _fields_ = [
    ("prog_fd", ctypes.c_uint32),
    ("retval", ctypes.c_uint32),
    ("data_size_in", ctypes.c_uint32),
    ("data_size_out", ctypes.c_uint32),
    ("data_in", ctypes.c_uint64),
    ("data_out", ctypes.c_uint64),
    ("repeat", ctypes.c_uint32),
    ("duration", ctypes.c_uint32),
    ("ctx_size_in", ctypes.c_uint32),
    ("ctx_size_out", ctypes.c_uint32),
    ("ctx_in", ctypes.c_uint64),
    ("ctx_out", ctypes.c_uint64),
    ("flags", ctypes.c_uint32),
    ("cpu", ctypes.c_uint32),
    ("batch_size", ctypes.c_uint32),
    ("_pad", ctypes.c_uint8 * 64),
  ]


_BPF_PROG_TEST_RUN = 10
# The bpf(2) syscall number is per-architecture. Hardcoding the
# x86_64 value made every BPF_PROG_TEST_RUN fail with ENOSYS on the
# aarch64 rig — the loader (libbpf) worked, so the failure only
# surfaced when the oracle actually executed a program.
_NR_BPF_BY_MACHINE = {
  "x86_64": 321,
  "aarch64": 280,
  "riscv64": 280,
}
_NR_BPF = _NR_BPF_BY_MACHINE.get(platform.machine(), 321)


# The head of `struct __sk_buff` (<linux/bpf.h>): len, pkt_type, mark.
# BPF_PROG_TEST_RUN takes a shorter context than the whole struct and
# zero-fills the rest; of these three only `mark` may be nonzero.
_SKB_CTX_HEAD = 12
_SKB_MARK_OFFSET = 8
# What the kernel copies back is the whole struct: a smaller buffer is
# ENOSPC. Larger than any `struct __sk_buff` so far.
_SKB_CTX_OUT = 512


def bpf_prog_test_run_mark(
  prog_fd: int, packet: bytes, mark: int,
) -> tuple[XdpAction, bytes, int]:
  """BPF_PROG_TEST_RUN of a tc program on an skb carrying `mark`.

  Returns the verdict, the frame and the mark the program left. The
  kernel copies `mark` into the skb it builds and back out of it after
  the run (`convert___skb_to_skb`, `convert_skb_to___skb`).
  """
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  ctx_in = (ctypes.c_ubyte * _SKB_CTX_HEAD)()
  struct.pack_into("<I", ctx_in, _SKB_MARK_OFFSET, mark & 0xFFFFFFFF)
  ctx_out = (ctypes.c_ubyte * _SKB_CTX_OUT)()
  attr = _BpfAttrTestRun(
    prog_fd=prog_fd, retval=0, data_size_in=len(packet),
    data_size_out=len(data_out), data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out), repeat=1, duration=0,
    ctx_size_in=_SKB_CTX_HEAD, ctx_size_out=_SKB_CTX_OUT,
    ctx_in=ctypes.addressof(ctx_in), ctx_out=ctypes.addressof(ctx_out),
    flags=0, cpu=0, batch_size=0,
  )
  rc = libc.syscall(_NR_BPF, _BPF_PROG_TEST_RUN, ctypes.byref(attr),
                    ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  out = bytes(data_out[:attr.data_size_out])
  (mark_out,) = struct.unpack_from("<I", bytes(ctx_out), _SKB_MARK_OFFSET)
  return tc_verdict(ctypes.c_int32(attr.retval).value), out, mark_out


def test_run_repeat(prog_fd: int, packet: bytes, repeat: int) -> int:
  """BPF_PROG_TEST_RUN of `packet` `repeat` times on the calling CPU.

  Returns the kernel's mean duration of one run, in nanoseconds. The
  verdict is not read: a caller of this wants what the runs did to the
  maps, or what they cost.
  """
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()
  attr = _BpfAttrTestRun(
    prog_fd=prog_fd, retval=0, data_size_in=len(packet),
    data_size_out=len(data_out), data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out), repeat=repeat, duration=0,
    ctx_size_in=0, ctx_size_out=0, ctx_in=0, ctx_out=0, flags=0, cpu=0,
    batch_size=0,
  )
  rc = libc.syscall(_NR_BPF, _BPF_PROG_TEST_RUN, ctypes.byref(attr),
                    ctypes.sizeof(attr))
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")
  return attr.duration


@dataclass(frozen=True)
class ParallelResult:
  """What `run_parallel` measured.

  `counter_totals` is each counter slot summed over every CPU after
  all the runs; `ns_per_run` the kernel's mean cost of one run on each
  CPU used, by CPU index (0 the first of them).
  """
  counter_totals: dict[int, int]
  ns_per_run: dict[int, int]


def run_parallel(
  c_source: str,
  packet: bytes | list[bytes],
  n_cpus: int,
  repeat: int,
  map_init: dict[str, dict[bytes, bytes]] | None = None,
  counter_slots: int = 0,
) -> ParallelResult:
  """Run one loaded program on `n_cpus` CPUs AT ONCE, `repeat` times each.

  One thread per CPU, each moved to its CPU and released together, so
  the CPUs really do race on the program's maps -- what a sequence,
  one packet at a time, can never do. That is the test a shared
  counter has to pass: N CPUs spending one budget concurrently must
  spend exactly that budget, and a per-CPU one N of them.

  `packet` is every CPU's, or a list holding each CPU's own (to race
  on different keys rather than one). The CPUs are the first `n_cpus`
  this process may run on. Raises
  BpfUnavailable when there are fewer, or BPF cannot be loaded.
  """
  import threading
  if not _can_load_bpf():
    raise BpfUnavailable(
      "kernel BPF load unavailable: not root and "
      "unprivileged_bpf_disabled is set")
  allowed = sorted(os.sched_getaffinity(0))
  if n_cpus > len(allowed):
    raise BpfUnavailable(
      f"{n_cpus} CPUs asked for and this process may run on "
      f"{len(allowed)}")
  packets = packet if isinstance(packet, list) else [packet] * n_cpus
  libbpf = _open_libbpf()
  with compile_c(c_source) as compiled:
    obj = _open_onto(libbpf, compiled.obj_path, None, frozenset())
    try:
      for map_name, entries in (map_init or {}).items():
        _populate_map(libbpf, obj, map_name, entries)
      prog_fd, _ = _resolve_entry_prog(libbpf, obj)
      gate = threading.Barrier(n_cpus)
      costs: dict[int, int] = {}
      errors: list[BaseException] = []

      def worker(index: int) -> None:
        try:
          os.sched_setaffinity(0, {allowed[index]})
          gate.wait()
          costs[index] = test_run_repeat(prog_fd, packets[index], repeat)
        except BaseException as exc:  # pylint: disable=broad-except
          errors.append(exc)
          gate.abort()

      threads = [threading.Thread(target=worker, args=(i,))
                 for i in range(n_cpus)]
      for t in threads:
        t.start()
      for t in threads:
        t.join()
      if errors:
        raise errors[0]
      totals = (_read_counter_totals(libbpf, obj, counter_slots)
                if counter_slots else {})
    finally:
      libbpf.bpf_object__close(obj)
  return ParallelResult(counter_totals=totals, ns_per_run=costs)


def _bpf_prog_test_run(prog_fd: int, packet: bytes) -> XdpAction:
  """Invoke BPF_PROG_TEST_RUN, returning only the XDP action."""
  return _bpf_prog_test_run_out(prog_fd, packet)[0]


def tc_verdict(retval: int) -> XdpAction:
  """A tc program's return code as the verdict the oracles compare.

  TC_ACT_OK (0) hands the packet on, TC_ACT_SHOT (2) drops it, and
  TC_ACT_REDIRECT (7) is a delivery to an endpoint (IV-A3: what
  `bpf_redirect_peer` and `bpf_redirect` return); FWL's tc programs
  return nothing else. Anything else -- TC_ACT_UNSPEC (-1) above all,
  which under tcx is TCX_NEXT and means "the next program decides" --
  is not a verdict and is refused rather than read as one.
  """
  if retval == 0:
    return XdpAction.PASS
  if retval == 2:
    return XdpAction.DROP
  if retval == 7:
    return XdpAction.REDIRECT
  raise RuntimeError(f"unexpected tc retval {retval}")


def _bpf_prog_test_run_out(
  prog_fd: int, packet: bytes, prog_type: int = BPF_PROG_TYPE_XDP,
) -> tuple[XdpAction, bytes]:
  """Invoke BPF_PROG_TEST_RUN, returning the action and output packet.

  The output packet is the frame as the program left it — for a NAT
  program, the rewritten headers — so the caller can verify the
  translated fields and recompute checksums (Phase 5).

  A `sched_cls` program (IV-A4) is run the same way: the kernel builds
  an skb on the loopback device with the frame as its linear data,
  Ethernet header included, and `retval` is the TC_ACT_* code."""
  libc = ctypes.CDLL("libc.so.6", use_errno=True)
  libc.syscall.restype = ctypes.c_long

  # XDP requires at least ETH_HLEN + sizeof(iphdr) = 34 bytes input
  # and may write the packet out — give it generous output room.
  data_in = (ctypes.c_ubyte * len(packet)).from_buffer_copy(packet)
  data_out = (ctypes.c_ubyte * max(len(packet) + 256, 1500))()

  attr = _BpfAttrTestRun(
    prog_fd=prog_fd,
    retval=0,
    data_size_in=len(packet),
    data_size_out=len(data_out),
    data_in=ctypes.addressof(data_in),
    data_out=ctypes.addressof(data_out),
    repeat=1,
    duration=0,
    ctx_size_in=0,
    ctx_size_out=0,
    ctx_in=0,
    ctx_out=0,
    flags=0,
    cpu=0,
    batch_size=0,
  )

  rc = libc.syscall(
    _NR_BPF,
    _BPF_PROG_TEST_RUN,
    ctypes.byref(attr),
    ctypes.sizeof(attr),
  )
  if rc < 0:
    err = ctypes.get_errno()
    raise OSError(err, f"BPF_PROG_TEST_RUN failed: errno={err}")

  retval = attr.retval
  out = bytes(data_out[:attr.data_size_out])
  if prog_type == BPF_PROG_TYPE_SCHED_CLS:
    return tc_verdict(ctypes.c_int32(retval).value), out
  # XDP_DROP=1, XDP_PASS=2, XDP_TX=3, XDP_REDIRECT=4. v0.4 `redirect to`
  # produces XDP_REDIRECT (§ 6.3); v0.1-v0.3 only ever PASS or DROP.
  if retval == 1:
    return XdpAction.DROP, out
  if retval == 2:
    return XdpAction.PASS, out
  if retval == 3:
    # XDP_TX: a `reject`'s answer, in `out`.
    return XdpAction.TX, out
  if retval == 4:
    return XdpAction.REDIRECT, out
  raise RuntimeError(f"unexpected XDP retval {retval}")
