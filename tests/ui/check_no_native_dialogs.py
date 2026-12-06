#!/usr/bin/env python3
"""Fail if the console could open a native browser dialog.

The console asks in its own dialog (console.js, `ask`): never the
browser's confirm(), prompt() or alert(), never HTMX's hx-prompt (which
calls prompt() itself), and never a beforeunload "leave this page?".
This reads every script and template the console serves and names each
place that would. Vendored libraries are not read: they are not ours to
change and are checked by the browser run, which fails on any native
dialog whoever opened it.

Usage: check_no_native_dialogs.py <dir> [<dir> ...]
"""
import pathlib
import re
import sys

# Called as a function, on window or bare. `ask(`, `Console.ask(` and a
# word that merely ends in one of the three are something else.
CALL = re.compile(r"(?<![A-Za-z0-9_$.])(?:window\.)?(confirm|prompt|alert)\(")
ATTRIBUTE = re.compile(r"\bhx-prompt\b|\bbeforeunload\b|\bonbeforeunload\b")
OURS = (".js", ".inja", ".html")
VENDORED = ("cm6", "htmx", "uplot", "vendor")


def comment_free(line, suffix):
  """The line without a trailing // comment (scripts only)."""
  if suffix != ".js":
    return line
  at = line.find("//")
  return line if at < 0 else line[:at]


def findings(root):
  """Yield `path:line: text` for each native dialog under `root`."""
  for path in sorted(pathlib.Path(root).rglob("*")):
    if not path.is_file() or path.suffix not in OURS:
      continue
    if any(part.lower().startswith(VENDORED) for part in path.parts):
      continue
    in_block = False
    for number, raw in enumerate(path.read_text().splitlines(), 1):
      line = raw
      if path.suffix == ".js":
        # Block comments say what is not done; they are not code.
        if in_block:
          if "*/" not in line:
            continue
          line = line.split("*/", 1)[1]
          in_block = False
        if "/*" in line and "*/" not in line.split("/*", 1)[1]:
          line = line.split("/*", 1)[0]
          in_block = True
      line = comment_free(line, path.suffix)
      if CALL.search(line) or ATTRIBUTE.search(line):
        yield f"{path}:{number}: {raw.strip()}"


def main(argv):
  """Check every directory named; 1 if any native dialog is found."""
  if len(argv) < 2:
    print(__doc__)
    return 2
  found = [f for root in argv[1:] for f in findings(root)]
  for f in found:
    print(f)
  if found:
    print(f"{len(found)} native browser dialog(s): use Console.ask")
    return 1
  return 0


if __name__ == "__main__":
  sys.exit(main(sys.argv))
