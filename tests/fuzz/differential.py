#!/usr/bin/env python3
"""f-l7's parsers against fwl's own, over the seed corpus and more.

The daemon's C++ parsers (`l7_dump`, one JSON line per file) and the
oracles' Python parser (`fwl/fwl/l7_parse.py`, `parse`) must say the
same thing about every input: ok, incomplete or invalid, the reason,
the bytes consumed, and every fact (SNI, ALPN, ECH, versions, Host).
Otherwise the oracles and the daemon would disagree on what a flow is
(LAYER7_REDESIGN.md § 10).

The inputs: every file of `tests/fuzz/corpus/{tls,http}`; for each, a
spread of its prefixes and a deterministic set of single-byte changes;
and every file under each `--extra` directory (a fuzzer's corpus).

Exits 77 (ctest's skip) while `fwl/fwl/l7_parse.py` does not exist.

  differential.py --dump build/tests/l7_dump --repo . [--extra DIR ...]
"""

import argparse
import importlib
import json
import pathlib
import random
import subprocess
import sys
import tempfile

SKIP = 77
PREFIXES = 24
MUTATIONS = 24
BATCH = 500

def cpp_view(record):
  """What the C++ side says, in the form both are compared in."""
  view = {"status": record["status"], "reason": record["reason"],
          "consumed": record["consumed"], "sni": record["sni"],
          "alpn": [bytes(a) for a in record["alpn"]], "ech": record["ech"],
          "host": record["host"], "versions": None}
  if record.get("kind") == "tls":
    view["versions"] = list(record["versions"])
  return view

def python_view(module, data):
  """What `fwl.l7_parse.parse` says about `data`."""
  r = module.parse(data)
  view = {"status": r.status, "reason": r.reason,
          "consumed": r.consumed if r.status == "ok" else 0, "sni": None,
          "alpn": [], "ech": False, "host": None, "versions": None}
  if r.tls is not None:
    view["sni"] = r.tls.sni
    view["alpn"] = [a.encode("latin-1") for a in r.tls.alpn]
    view["ech"] = r.tls.ech
    view["versions"] = list(r.tls.versions)
  if r.http is not None:
    view["host"] = r.http.host
  return view

def variants(name, data, rng):
  """(name, bytes) of `data`, its prefixes and single-byte changes."""
  yield name, data
  cuts = sorted({rng.randrange(len(data) + 1) for _ in range(PREFIXES)}
                | {0, 1, 5, 6, 9, len(data) - 1})
  for n in cuts:
    if 0 <= n < len(data):
      yield f"{name}[:{n}]", data[:n]
  for _ in range(MUTATIONS if data else 0):
    i = rng.randrange(len(data))
    b = bytearray(data)
    b[i] = rng.choice((0, 1, 0x7F, 0xFF, b[i] ^ 0x01, b[i] ^ 0x80))
    yield f"{name}@{i}={b[i]}", bytes(b)

def dump(binary, inputs, tmp):
  """`l7_dump`'s records for `inputs`, in their order."""
  out = []
  for start in range(0, len(inputs), BATCH):
    paths = []
    for i, (_, data) in enumerate(inputs[start:start + BATCH]):
      p = pathlib.Path(tmp) / f"{start + i}.bin"
      p.write_bytes(data)
      paths.append(str(p))
    text = subprocess.run([str(binary)] + paths, capture_output=True,
                          check=True, text=True).stdout
    out += [json.loads(line) for line in text.splitlines()]
  return out

def main():
  """Compares both sides on every input; exits 1 on a difference."""
  parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  parser.add_argument("--dump", required=True, type=pathlib.Path)
  parser.add_argument("--repo", required=True, type=pathlib.Path)
  parser.add_argument("--extra", action="append", default=[],
                      type=pathlib.Path)
  args = parser.parse_args()
  if not (args.repo / "fwl" / "fwl" / "l7_parse.py").exists():
    print("skipped: fwl/fwl/l7_parse.py does not exist yet (milestone 2)")
    return SKIP
  sys.path.insert(0, str(args.repo / "fwl"))
  module = importlib.import_module("fwl.l7_parse")
  corpus = args.repo / "tests" / "fuzz" / "corpus"
  rng = random.Random(1)
  inputs = []
  for d in ("tls", "http"):
    for p in sorted((corpus / d).iterdir()):
      inputs += list(variants(f"{d}/{p.name}", p.read_bytes(), rng))
  for d in args.extra:
    inputs += [(str(p), p.read_bytes()) for p in sorted(d.iterdir())
               if p.is_file()]
  with tempfile.TemporaryDirectory() as tmp:
    records = dump(args.dump, inputs, tmp)
  differ = 0
  for (name, data), record in zip(inputs, records):
    cpp = cpp_view(record)
    py = python_view(module, data)
    if cpp != py:
      differ += 1
      if differ <= 20:
        print(f"{name}:\n  c++    {cpp}\n  python {py}")
  print(f"{len(inputs)} inputs, {differ} differ")
  return 1 if differ else 0

if __name__ == "__main__":
  sys.exit(main())
