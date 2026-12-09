"""A journalctl for f-confd's `journal` verb to run in a test.

It reads the entries from `journal.jsonl` beside the copy that runs
(one `journalctl -o json` object a line, oldest first) and answers the
arguments f/confd/journal_verb.cc builds: `--unit`, `--identifier`,
`--priority=0..<p>`, `--since=@<s>`, `--until=@<s>`, `--grep` (the
literal pattern, any case), `--after-cursor` and `--lines`. A test adds
a line to the file and the next ask has it, which is what a follow and
the explorer are tested by.

  write_journalctl(dir) puts an executable copy in `dir`;
  append_entry(dir, ...) adds an entry.
"""
import fnmatch
import json
import os
import re
import stat
import sys

JOURNAL = "journal.jsonl"


def write_journalctl(directory):
  """An executable journalctl in `directory`, run by this Python."""
  path = os.path.join(directory, "journalctl")
  with open(__file__, encoding="utf-8") as f:
    body = f.read()
  with open(path, "w", encoding="utf-8") as f:
    f.write(f"#!{sys.executable}\n{body}")
  os.chmod(path, os.stat(path).st_mode | stat.S_IXUSR | stat.S_IXGRP |
           stat.S_IXOTH)
  open(os.path.join(directory, JOURNAL), "a", encoding="utf-8").close()
  return path


def append_entry(directory, seconds, unit, priority, message):
  """Add one entry; its cursor is its number in the file."""
  path = os.path.join(directory, JOURNAL)
  with open(path, encoding="utf-8") as f:
    n = sum(1 for _ in f)
  entry = {
      "__REALTIME_TIMESTAMP": str(int(seconds * 1000000)),
      "__CURSOR": f"s=fake;i={n + 1}",
      "_SYSTEMD_UNIT": unit,
      "PRIORITY": str(priority),
      "_PID": "4242",
      "SYSLOG_IDENTIFIER": unit.split(".")[0],
      "MESSAGE": message,
  }
  with open(path, "a", encoding="utf-8") as f:
    f.write(json.dumps(entry) + "\n")


def _index(cursor):
  m = re.search(r"i=(\d+)", cursor or "")
  return int(m.group(1)) if m else 0


def answer(argv, entries):
  """The entries journalctl would print for `argv`, oldest first."""
  units, idents = [], []
  most_urgent_least = 7
  since = until = None
  grep = None
  after = 0
  lines = None
  for a in argv:
    key, _, value = a.partition("=")
    if key == "--unit":
      units.append(value)
    elif key == "--identifier":
      idents.append(value)
    elif key == "--priority":
      most_urgent_least = int(value.split("..")[-1])
    elif key == "--since":
      since = int(value.lstrip("@"))
    elif key == "--until":
      until = int(value.lstrip("@"))
    elif key == "--grep":
      grep = re.sub(r"\\(.)", r"\1", value).lower()
    elif key == "--after-cursor":
      after = _index(value)
    elif key == "--lines":
      lines = int(value)
  out = []
  for e in entries:
    t = int(e["__REALTIME_TIMESTAMP"]) // 1000000
    if units and not any(fnmatch.fnmatch(e["_SYSTEMD_UNIT"], u)
                         for u in units):
      continue
    if idents and e.get("SYSLOG_IDENTIFIER") not in idents:
      continue
    if int(e.get("PRIORITY", "6")) > most_urgent_least:
      continue
    if since is not None and t < since:
      continue
    if until is not None and t > until:
      continue
    if grep is not None and grep not in e["MESSAGE"].lower():
      continue
    if _index(e["__CURSOR"]) <= after:
      continue
    out.append(e)
  if lines is not None:
    out = out[-lines:] if lines > 0 else []
  return out


def main():
  here = os.path.dirname(os.path.abspath(sys.argv[0]))
  with open(os.path.join(here, JOURNAL), encoding="utf-8") as f:
    entries = [json.loads(ln) for ln in f if ln.strip()]
  for e in answer(sys.argv[1:], entries):
    print(json.dumps(e))
  return 0


if __name__ == "__main__":
  sys.exit(main())
