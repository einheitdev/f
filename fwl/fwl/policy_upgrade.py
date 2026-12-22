"""What an upgrade to 0.18 rewrites in a policy 0.17.0's firstboot wrote.

0.17.0's firstboot wrote a gateway's inside zones' management rules by
port alone, above the zone's `masquerade`:

  allow if pkt.proto == tcp and pkt.dst_port == 22
  allow if pkt.proto == tcp and pkt.dst_port == 443

`allow` hands a packet to the kernel untranslated, so every connection
the zone made to those ports anywhere left with its private source and
got no answer, and a rule by name on 443 held nothing. 0.18 writes them
for the box's own addresses (`pkt.to_box`), and this rewrites exactly
those two lines where they are as 0.17.0 wrote them: the whole line,
byte for byte, in an `@xdp` block with a `masquerade` below it. A line
anybody changed is left alone, and so is every other line (the compiler
warns of what is left, `nat_bypass.py`).

`fwl upgrade-policy` runs it: `fd.service` before every start of `fwd`
(`ExecStartPre`), and `f-update` once an update is confirmed. What it
does, in this order, for the policy `fd.yaml`'s `watch.source` names (a
file, or a policy directory):

  1. Nothing while an update waits to be confirmed (`f-update`'s state
     has `pending`): the updater that installed it checks that the
     policy is the one it was, and `f-update confirm` runs this again.
  2. Finds the lines; with none, says nothing and changes nothing (a
     second run, a box provisioned by 0.18).
  3. Compiles the policy as it would be (`analyzer.analyze` and
     `emitter.emit_bundle`, no clang). If it does not compile, leaves
     every file as it is and says why.
  4. For each file it changes: a copy of the file as it was beside it
     (`<name>.before-0.18`, kept if one is there already), then the new
     text written to a temporary file in the same directory and renamed
     over the old, with its mode and owner.
  5. One line on stdout for each line it changed, which the journal
     keeps under the unit that ran it.

It does not compile the bundle `fwd` runs: before a start the running
bundle is the one `current` names, and the policy as rewritten is
compiled by the next reload (`einheit-f reload firewall`, or `fwd`'s
watcher when the file changes under a running `fwd`, as it does after
`f-update confirm`).
"""
from __future__ import annotations

import dataclasses
import json
import os
import re
import tempfile
from pathlib import Path

from . import analyzer, emitter, parser, policydir
from .errors import FwlException

# The lines 0.17.0's firstboot wrote, by port, and what they become.
PORTS = (22, 443)
OLD = "allow if pkt.proto == tcp and pkt.dst_port == {port}"
NEW = "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == {port}"
_OLD_LINES = {OLD.format(port=p): NEW.format(port=p) for p in PORTS}
# Where a copy of a changed file is kept, beside it.
BACKUP_SUFFIX = ".before-0.18"
# f-update's state, whose `pending` is an update not yet confirmed.
UPDATE_STATE = Path("/var/lib/f/update/state.json")
DEFAULT_CONFIG = Path("/etc/f/fd.yaml")

_HOOK = re.compile(r"^[ \t]*@(xdp|tc_ingress|tc_egress)[ \t]*\(")
_MASQUERADE = re.compile(r"^[ \t]*masquerade(?![a-z0-9_])")

@dataclasses.dataclass(frozen=True)
class Change:
  """One line rewritten: in `file` (a policy directory's file by its
  name in it; the file's name for a one-file policy), at `line`."""
  file: str
  line: int
  old: str
  new: str

def rewrite_text(text: str, file: str = "") -> tuple[str, list[Change]]:
  """`text` with 0.17.0's management lines rewritten, and what changed.

  A line is rewritten when it is, without its line ending, exactly one
  of `_OLD_LINES`, inside an `@xdp` block (from its `@xdp(...)` line to
  the next block's), with a `masquerade` line below it in that block.
  """
  lines = text.splitlines(keepends=True)
  out = list(lines)
  changes: list[Change] = []
  # The blocks: (start, end) line indexes, `@xdp` ones only.
  starts = [i for i, ln in enumerate(lines) if _HOOK.match(ln)]
  bounds = list(zip(starts, starts[1:] + [len(lines)]))
  for start, end in bounds:
    if _HOOK.match(lines[start]).group(1) != "xdp":
      continue
    masq = [i for i in range(start + 1, end) if _MASQUERADE.match(lines[i])]
    if not masq:
      continue
    for i in range(start + 1, masq[-1]):
      body = lines[i].rstrip("\r\n")
      new = _OLD_LINES.get(body)
      if new is None:
        continue
      out[i] = new + lines[i][len(body):]
      changes.append(Change(file=file, line=i + 1, old=body, new=new))
  return "".join(out), changes

def compiles(files: dict[str, str] | str) -> str | None:
  """None when the policy compiles (analysis and code generation, no
  clang), else what the compiler said. `files` is a one-file policy's
  text, or a policy directory's files by name."""
  try:
    if isinstance(files, str):
      program = analyzer.analyze(parser.parse(files))
    else:
      assembled = policydir.assemble(files)
      program = analyzer.analyze(policydir.parse(assembled))
    emitter.emit_bundle(program)
  except FwlException as exc:
    return exc.error.format()
  except Exception as exc:
    # A compiler that falls over on the text has not compiled it.
    return f"{type(exc).__name__}: {exc}"
  return None

def watch_source(config: Path) -> Path | None:
  """The policy `fwd` compiles: `watch.source` of its fd.yaml, or None
  when the file names none (or cannot be read)."""
  import yaml
  try:
    doc = yaml.safe_load(config.read_text(encoding="utf-8")) or {}
  except (OSError, yaml.YAMLError):
    return None
  watch = doc.get("watch") if isinstance(doc, dict) else None
  source = watch.get("source") if isinstance(watch, dict) else None
  return Path(str(source)) if source else None

def update_pending(state: Path) -> bool:
  """True while an update waits to be confirmed (f-update's state)."""
  try:
    doc = json.loads(state.read_text(encoding="utf-8"))
  except (OSError, ValueError):
    return False
  return isinstance(doc, dict) and bool(doc.get("pending"))

def _write_atomic(path: Path, text: str) -> None:
  """Replace `path` with `text`: a temporary file in its directory,
  given its mode and owner, synced and renamed over it."""
  st = path.stat()
  fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
  try:
    with os.fdopen(fd, "w", encoding="utf-8", newline="") as f:
      f.write(text)
      f.flush()
      os.fsync(f.fileno())
    os.chmod(tmp, st.st_mode & 0o7777)
    if (st.st_uid, st.st_gid) != (os.getuid(), os.getgid()):
      try:
        os.chown(tmp, st.st_uid, st.st_gid)
      except PermissionError:
        pass
    os.replace(tmp, path)
  except BaseException:
    try:
      os.unlink(tmp)
    except OSError:
      pass
    raise

def _keep_copy(path: Path, text: str) -> Path:
  """The file as it was, beside it; an earlier copy is kept as it is."""
  backup = path.with_name(path.name + BACKUP_SUFFIX)
  if not backup.exists():
    backup.write_text(text, encoding="utf-8")
    os.chmod(backup, path.stat().st_mode & 0o7777)
  return backup

@dataclasses.dataclass
class Result:
  """What a run did: the lines it changed, and the lines it says."""
  changes: list[Change] = dataclasses.field(default_factory=list)
  said: list[str] = dataclasses.field(default_factory=list)
  # The policy had such lines and was left as it was (it would not
  # compile, or could not be written).
  refused: bool = False

def _read(source: Path, result: Result) -> dict[str, str] | None:
  """The policy's files by name (one for a one-file policy), or None
  when there is none, or a directory that is not a policy (said)."""
  if source.is_dir():
    try:
      return policydir.read_dir(source)
    except FwlException as exc:
      result.said.append(f"{source}: not read ({exc.error.message}); "
                         f"nothing changed")
      result.refused = True
      return None
  if source.is_file():
    return {source.name: source.read_text(encoding="utf-8")}
  return None

def found(source: Path) -> list[Change]:
  """The lines `upgrade` would rewrite, changing nothing."""
  files = _read(source, Result()) or {}
  return [c for name, text in files.items()
          for c in rewrite_text(text, name)[1]]

def upgrade(source: Path) -> Result:
  """Rewrite 0.17.0's management lines in the policy at `source`, a
  file or a policy directory. See the module's docstring."""
  result = Result()
  files = _read(source, result)
  if files is None:
    return result
  new_files = dict(files)
  for name, text in files.items():
    new, changes = rewrite_text(text, name)
    if changes:
      new_files[name] = new
      result.changes += changes
  if not result.changes:
    return result
  what = new_files if source.is_dir() else new_files[source.name]
  error = compiles(what)
  if error is not None:
    result.said.append(
      f"{source}: 0.17.0's management lines were not rewritten: the "
      f"policy as rewritten does not compile ({error}); nothing changed")
    result.changes = []
    result.refused = True
    return result
  for name in files:
    if new_files[name] == files[name]:
      continue
    path = source / name if source.is_dir() else source
    try:
      backup = _keep_copy(path, files[name])
      _write_atomic(path, new_files[name])
    except OSError as exc:
      result.said.append(f"{path}: not rewritten ({exc})")
      result.changes = [c for c in result.changes if c.file != name]
      result.refused = True
      continue
    where = str(source) if not source.is_dir() else str(source / name)
    for c in result.changes:
      if c.file == name:
        result.said.append(
          f"{where}:{c.line}: rewritten for the box's own addresses: "
          f"`{c.old}` -> `{c.new}` (as it was: {backup})")
  if result.changes:
    result.said.append(
      f"{source}: the rewritten policy takes effect at its next reload "
      f"(`einheit-f reload firewall`)")
  return result

def run(config: Path = DEFAULT_CONFIG, source: Path | None = None,
        state: Path = UPDATE_STATE) -> Result:
  """`fwl upgrade-policy`: the policy `config` names (or `source`),
  unless an update waits to be confirmed."""
  if source is None:
    source = watch_source(config)
  if source is None or not found(source):
    return Result()
  if update_pending(state):
    return Result(said=[
      f"{source}: 0.17.0's management lines are rewritten once the "
      f"update that waits to be confirmed is"])
  return upgrade(source)
