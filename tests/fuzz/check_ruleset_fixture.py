#!/usr/bin/env python3
"""The compiled `l7.json` the C++ reader is tested on is the compiler's.

`tests/data/l7/l7.json` is what fwl writes for `tests/data/l7/policy.fw`,
`tail.json` for `tail.fw` (a zone with a datapath tail), and
`proxy.json` for `proxy.fw` (`proxy to`, upstreams, terminated ports);
`tests/test_l7_eval.cc` reads them. This regenerates the ruleset with
fwl's own `l7ruleset.ruleset` (no BPF compile) and compares, so a change
to the format fails here, naming the fixture to regenerate:

  fwl compile --bundle <dir> tests/data/l7/policy.fw
  cp <dir>/l7.json tests/data/l7/l7.json

Exits 77 (ctest's skip) when fwl's ruleset writer is not there.
"""

import json
import pathlib
import sys

SKIP = 77

def main():
  """Compares the fixture with the compiler's ruleset of its policy."""
  repo = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
  if not (repo / "fwl" / "fwl" / "l7ruleset.py").exists():
    print("skipped: fwl/fwl/l7ruleset.py does not exist")
    return SKIP
  sys.path.insert(0, str(repo / "fwl"))
  from fwl import analyzer, l7ruleset, parser  # noqa: E402
  data = repo / "tests" / "data" / "l7"
  for policy, fixture in (("policy.fw", "l7.json"), ("tail.fw", "tail.json"),
                          ("proxy.fw", "proxy.json")):
    text = (data / policy).read_text(encoding="utf-8")
    want = l7ruleset.ruleset(analyzer.analyze(parser.parse(text)), text)
    have = json.loads((data / fixture).read_text(encoding="utf-8"))
    if want != have:
      print(f"tests/data/l7/{fixture} is not what fwl writes for {policy}; "
            "regenerate it (see this script's docstring)")
      return 1
    print(f"tests/data/l7/{fixture} is fwl's")
  return 0

if __name__ == "__main__":
  sys.exit(main())
