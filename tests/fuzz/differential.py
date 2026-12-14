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

QUIC the same way: every flow of `tests/fuzz/corpus/quic` (mode 0, its
datagrams as captured), with its datagrams reordered, dropped and
changed a byte at a time, through `quic::InitialReader` (`l7_dump
--quic`) and `fwl/fwl/l7_quic.py`'s `Reader`: each datagram's kind,
the status, the version and the hello's fields.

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

def frames(data):
  """A QUIC corpus file's datagrams (after its mode byte)."""
  out, at = [], 1
  while at + 2 <= len(data):
    n = int.from_bytes(data[at:at + 2], "big")
    out.append(data[at + 2:at + 2 + n])
    at += 2 + n
  return out

def framed(datagrams):
  """Datagrams as a mode 0 QUIC corpus file."""
  return b"\0" + b"".join(len(d).to_bytes(2, "big") + d for d in datagrams)

def quic_variants(name, data, rng):
  """(name, bytes) of a QUIC flow: as it is, reversed, each datagram
  alone, and single-byte changes in its first datagrams."""
  ds = frames(data)
  yield name, data
  yield f"{name}[reversed]", framed(ds[::-1])
  for i in range(len(ds)):
    yield f"{name}[{i}]", framed([ds[i]])
  for _ in range(MUTATIONS if ds else 0):
    k = rng.randrange(min(2, len(ds)))
    d = bytearray(ds[k])
    if not d:
      continue
    i = rng.randrange(min(len(d), 64)) if rng.random() < 0.5 else (
      rng.randrange(len(d)))
    d[i] ^= rng.choice((0x01, 0x80, 0xFF))
    yield f"{name}#{k}@{i}", framed(ds[:k] + [bytes(d)] + ds[k + 1:])

def quic_python_view(module, data):
  """What `fwl.l7_quic.Reader` says about a flow's datagrams."""
  r = module.Reader()
  kinds = [r.add(d) for d in frames(data)] if data else []
  r.finish()
  view = {"kinds": kinds, "status": r.status, "version": r.version,
          "sni": None, "alpn": [], "ech": False}
  if r.status == module.HELLO:
    t = r.result.tls
    view.update(sni=t.sni, alpn=[a.encode("latin-1") for a in t.alpn],
                ech=t.ech)
  return view

def quic_cpp_view(record):
  """What `l7_dump --quic` says, in the same form."""
  return {"kinds": record["kinds"], "status": record["status"],
          "version": record["version"], "sni": record["sni"],
          "alpn": [bytes(a) for a in record["alpn"]], "ech": record["ech"]}

def dump(binary, inputs, tmp, flags=()):
  """`l7_dump`'s records for `inputs`, in their order."""
  out = []
  for start in range(0, len(inputs), BATCH):
    paths = []
    for i, (_, data) in enumerate(inputs[start:start + BATCH]):
      p = pathlib.Path(tmp) / f"{start + i}.bin"
      p.write_bytes(data)
      paths.append(str(p))
    text = subprocess.run([str(binary), *flags] + paths,
                          capture_output=True,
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
  quic_inputs = []
  for p in sorted((corpus / "quic").iterdir()):
    data = p.read_bytes()
    # Mode 0 alone: a flow's datagrams as they came (fuzz_l7_quic.cc).
    if data[:1] == b"\0":
      quic_inputs += list(quic_variants(f"quic/{p.name}", data, rng))
  quic = importlib.import_module("fwl.l7_quic")
  with tempfile.TemporaryDirectory() as tmp:
    records = dump(args.dump, inputs, tmp)
    quic_records = dump(args.dump, quic_inputs, tmp, ("--quic",))
  differ = 0
  compared = [(name, cpp_view(record), python_view(module, data))
              for (name, data), record in zip(inputs, records)]
  compared += [(name, quic_cpp_view(record), quic_python_view(quic, data))
               for (name, data), record in zip(quic_inputs, quic_records)]
  for name, cpp, py in compared:
    if cpp != py:
      differ += 1
      if differ <= 20:
        print(f"{name}:\n  c++    {cpp}\n  python {py}")
  print(f"{len(compared)} inputs, {differ} differ")
  return 1 if differ else 0

if __name__ == "__main__":
  sys.exit(main())
