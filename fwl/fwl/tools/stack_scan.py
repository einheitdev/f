"""Which policies' programs need more stack than a kernel allows.

Compiles every object of every policy given (by default fwl's corpus,
its `.pkt` and `.sock` cases, and its examples), each distinct C source
once, and counts each program's deepest chain of frames as Linux 6.6
and Linux 6.12 count it (`fwl/stack_budget.py`). Prints every chain
over the verifier's 512 bytes, and with `--top` the deepest of the
rest, per kernel:

  python3 -m fwl.tools.stack_scan -j 6 --top 10
  python3 -m fwl.tools.stack_scan --json out.json some.fw other.fw

A policy the compiler refuses (the corpus' `fail_` cases) is counted
and skipped. Needs clang and llvm-objdump, no privilege: nothing is
loaded.
"""
from __future__ import annotations

import argparse
import concurrent.futures
import hashlib
import json
import os
import pathlib
import sys
import tempfile

import yaml

from fwl import analyzer, bpf_runner, emitter, parser, pkt
from fwl import stack_budget as sb

_FWL = pathlib.Path(__file__).resolve().parents[2]

def default_sources() -> list[pathlib.Path]:
  """fwl's corpus cases and examples."""
  corpus = _FWL / "tests" / "corpus"
  return (sorted(corpus.rglob("*.pkt")) + sorted(corpus.rglob("*.sock"))
          + sorted((_FWL / "examples").rglob("*.fw")))

def policy_text(path: pathlib.Path) -> str | None:
  """The policy a file holds: a `.fw` file itself, a case's
  `source_fw`; None for a case without one."""
  if path.suffix == ".fw":
    return path.read_text()
  if path.suffix == ".pkt":
    return pkt.load(path).source_fw or None
  doc = yaml.safe_load(path.read_text())
  return (doc or {}).get("source_fw") or None

def emit(text: str) -> dict[str, str]:
  """The bundle's files of one policy text."""
  return emitter.emit_bundle(analyzer.analyze(parser.parse(text)))

def source_key(src: str, headers: dict[str, str]) -> str:
  """What one object is compiled from, as a key: its C and headers."""
  h = hashlib.sha256(src.encode())
  for name in sorted(headers):
    h.update(name.encode() + headers[name].encode())
  return h.hexdigest()[:24]

def plan(paths: list[pathlib.Path], root: pathlib.Path):
  """({key: (C, headers)}, {name: {object: key}}, [refused names]) of
  every policy in `paths`, names relative to `root`."""
  sources, objects, refused = {}, {}, []
  for path in paths:
    try:
      name = str(path.relative_to(root))
    except ValueError:
      name = str(path)
    try:
      text = policy_text(path)
      if text is None:
        continue
      files = emit(text)
    except Exception:  # noqa: BLE001 -- a refusal of any kind is skipped
      refused.append(name)
      continue
    headers = {n: s for n, s in files.items() if not n.endswith(".bpf.c")}
    objects[name] = {}
    for n, src in sorted(files.items()):
      if n.endswith(".bpf.c"):
        key = source_key(src, headers)
        sources.setdefault(key, (src, headers))
        objects[name][n.removesuffix(".bpf.c")] = key
  return sources, objects, refused

def _compile(key, src, headers, work):
  one = work / key
  one.mkdir()
  for name, text in headers.items():
    (one / name).write_text(text)
  with bpf_runner.compile_c(src, work_dir=one) as c:
    return sb.measure(c.obj_path)

def measure(sources: dict, jobs: int) -> dict:
  """{key: {kernel: {program: chain}}} of every source, `jobs` at once.
  A source clang refuses measures as None."""
  out = {}
  with tempfile.TemporaryDirectory() as d, \
      concurrent.futures.ThreadPoolExecutor(jobs) as pool:
    futures = {k: pool.submit(_compile, k, s, h, pathlib.Path(d))
               for k, (s, h) in sources.items()}
    for k, f in futures.items():
      try:
        out[k] = f.result()
      except Exception:  # noqa: BLE001 -- reported as not compiled
        out[k] = None
  return out

def rows(objects: dict, measured: dict) -> list[dict]:
  """One row per (policy, object, kernel, program), deepest first."""
  out = []
  for name, objs in objects.items():
    for obj, key in objs.items():
      kernels = measured.get(key)
      if kernels is None:
        continue
      for kernel, progs in kernels.items():
        for prog, chain in progs.items():
          out.append({"policy": name, "object": obj, "kernel": kernel,
                      "program": prog, "bytes": chain.bytes,
                      "frames": list(chain.frames)})
  out.sort(key=lambda r: (-r["bytes"], r["kernel"], r["policy"],
                          r["object"], r["program"]))
  return out

def report(table: list[dict], top: int = 0,
           limit: int = sb.LIMIT) -> str:
  """Every row over `limit`, and the `top` deepest of the rest, by
  kernel."""
  lines = []
  for kernel in [k.name for k in sb.KERNELS]:
    mine = [r for r in table if r["kernel"] == kernel]
    over = [r for r in mine if r["bytes"] > limit]
    lines.append(f"Linux {kernel}: {len(over)} programs over {limit} "
                 f"bytes, of {len(mine)}")
    shown = over + [r for r in mine if r["bytes"] <= limit][:top]
    for r in shown:
      lines.append(f"  {r['bytes']:4} {r['policy']} {r['object']} "
                   f"{r['program']} ({' -> '.join(r['frames'])})")
  return "\n".join(lines)

def main(argv=None) -> int:
  """Command line entry point. 1 when some program is over the limit."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("paths", nargs="*", type=pathlib.Path,
                  help="policies (.fw) and corpus cases (.pkt, .sock); "
                  "default: fwl's corpus and examples")
  ap.add_argument("-j", "--jobs", type=int,
                  default=min(6, os.cpu_count() or 1))
  ap.add_argument("--top", type=int, default=0,
                  help="also show this many of the deepest under the limit")
  ap.add_argument("--json", type=pathlib.Path,
                  help="write every row here")
  args = ap.parse_args(argv)
  paths = args.paths or default_sources()
  sources, objects, refused = plan(paths, _FWL.parent)
  measured = measure(sources, args.jobs)
  table = rows(objects, measured)
  failed = [k for k, v in measured.items() if v is None]
  print(f"{len(objects)} policies, {len(refused)} refused by the "
        f"compiler, {len(sources)} distinct objects, {len(failed)} that "
        f"clang refused")
  print(report(table, args.top))
  if failed:
    print("clang refused: " + ", ".join(
        f"{name} {obj}" for name, objs in objects.items()
        for obj, key in objs.items() if key in failed))
  if args.json:
    args.json.write_text(json.dumps(
        {"refused": refused, "rows": table, "unbuilt": [
            [name, obj] for name, objs in objects.items()
            for obj, key in objs.items() if key in failed]}, indent=1))
  return 1 if any(r["bytes"] > sb.LIMIT for r in table) else 0

if __name__ == "__main__":
  sys.exit(main())
