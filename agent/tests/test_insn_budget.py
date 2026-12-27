"""Every policy the agent writes at its widest leaves the verifier room.

The verifier walks at most 1,000,000 instructions of one program
(`fwl/fwl/insn_budget.py`) and how far it walks depends on the kernel.
On Linux 6.6.164 the uplink's @tc_egress of the `*-node` shapes (a
FirewallPolicy by name for the node's own connections) took 506,732,
51% of the limit, where 6.12 took 164,204; nothing in the object's
size says so, and a policy that crosses the limit fails to load on a
user's node, not in a test. Since `5d6b5ba9` (the masquerade's port walk
a global function) it is 256k on 6.6 and 144k on 6.12.

This loads every object of the widest shapes `test_stack_budget.py`
measures (each of `widest()` with every policy by name, tls, proxy and
node variant), on the running kernel, and fails when a program takes
more than `insn_budget.HEADROOM` (60%) of the limit. On 6.12 that is
about four times the widest measured; on 6.6 a little over twice. It
needs CAP_BPF and skips without it, as the BPF oracles do: run it as
root in network, mount and pid namespaces of its own with a private
bpffs (CONTRIBUTING.md, "Tests that need root"). It pins nothing.

The kernel it ran on and every program's count are printed (`-s`), so a
run on 6.6 is the record of its counts.
"""

import concurrent.futures
import hashlib
import os
import pathlib
import platform
import shutil
import tempfile

import pytest

import test_stack_budget as tsb
from fwl import analyzer, bpf_runner, emitter, parser
from fwl import insn_budget as ib

def widest_shapes():
  """(name, policy text) of each of `tsb.widest()` and its variants."""
  bases = {name for name, _ in tsb.widest()}
  for name, text in tsb.all_shapes():
    if name.split("-")[0] in ("native", "tunnel") and any(
        name == b or name.startswith(b + "-") for b in bases):
      yield name, text

def _load(key, src, headers, work):
  """{program: insn_budget.Program} of one C source beside its headers."""
  one = work / key
  one.mkdir()
  for name, text in headers.items():
    (one / name).write_text(text)
  with bpf_runner.compile_c(src, work_dir=one) as c:
    return ib.verified(c.obj_path)

def measure(named_texts, work, jobs=None):
  """{shape: {object: {program: Program}}}, each distinct C source
  (with its headers) compiled and loaded once, `jobs` at a time."""
  sources = {}
  plan = {}
  for name, text in named_texts:
    files = emitter.emit_bundle(analyzer.analyze(parser.parse(text)))
    headers = {n: s for n, s in files.items() if not n.endswith(".bpf.c")}
    plan[name] = {}
    for n, src in sorted(files.items()):
      if not n.endswith(".bpf.c"):
        continue
      h = hashlib.sha256(src.encode())
      for hn in sorted(headers):
        h.update(hn.encode() + headers[hn].encode())
      key = h.hexdigest()[:20]
      sources.setdefault(key, (src, headers))
      plan[name][n.removesuffix(".bpf.c")] = key
  jobs = jobs or min(4, os.cpu_count() or 1)
  with concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    futures = {k: pool.submit(_load, k, s, h, work)
               for k, (s, h) in sources.items()}
    done = {k: f.result() for k, f in futures.items()}
  return {name: {o: done[k] for o, k in objs.items()}
          for name, objs in plan.items()}

@pytest.fixture(scope="module")
def loaded():
  """Every widest shape, loaded once on this kernel."""
  if not bpf_runner._can_load_bpf():
    pytest.skip("needs CAP_BPF to load BPF")
  if not shutil.which("clang"):
    pytest.skip("clang not found")
  with tempfile.TemporaryDirectory() as d:
    return measure(widest_shapes(), pathlib.Path(d))

def test_the_widest_shapes_are_the_ones_measured():
  names = [n for n, _ in widest_shapes()]
  assert len(names) == len(set(names))
  for base, _ in tsb.widest():
    for v in ("", "-l7", "-fwl7", "-node", "-fwl7-node", "-proxy",
              "-fwl7-node-hostnet", f"-node-hostnet{tsb.HOSTNET}",
              "-fwl7-node-hostnetpkt", f"-node-hostnetpkt{tsb.HOSTNET}"):
      assert base + v in names
  assert "native-none-fqdn-sni-fwl7-node" in names
  # The covering set is the stack test's alone.
  assert not any(n.startswith(("widest-", "pairs-")) for n in names)

def test_every_widest_program_keeps_the_headroom(loaded):
  kernel = platform.release()
  for shape, objs in loaded.items():
    for obj, progs in objs.items():
      for name, p in progs.items():
        print(f"{kernel} {shape:34} {obj:18} {name:20} {p.insns:>9,}")
  over = []
  for shape, objs in loaded.items():
    over += [f"{shape} {line}" for line in ib.over(objs)]
  assert not over, (f"over {ib.HEADROOM:.0%} of the verifier's limit on "
                    f"{kernel}:\n" + "\n".join(over))

def test_the_hostnet_uplink_egress_is_measured(loaded):
  # The uplink's @tc_egress that walks the sockets' cgroups, beside the
  # node's own rules by name.
  for base, _ in tsb.widest():
    for v in ("-fwl7-node-hostnet", f"-node-hostnet{tsb.HOSTNET}",
              "-fwl7-node-hostnetpkt", f"-node-hostnetpkt{tsb.HOSTNET}"):
      progs = loaded[base + v]["uplink.tc_egress"]
      assert progs["fwl_tc_egress"].insns > 10_000, base + v

def test_the_node_rules_uplink_egress_is_measured(loaded):
  # The program that reached 51% on 6.6 is found, or the test above
  # passes on nothing.
  for base, _ in tsb.widest():
    progs = loaded[f"{base}-node"]["uplink.tc_egress"]
    assert progs["fwl_tc_egress"].insns > 10_000
