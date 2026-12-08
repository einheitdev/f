"""A policy written as a directory: `main.fw` and one file per zone.

A box's policy is one compilation unit. It may be written as one file
(`rules.fw`) or as a directory:

  <dir>/main.fw            everything outside a zone's blocks: the
                           `zone` / `endpoints` declarations, the
                           tables, the helper `def`s, and the comments
                           between them
  <dir>/zones/<zone>.fw    the blocks of one zone: its `@xdp(<zone>)`
                           block, or the `@tc_ingress(<zone>)` and
                           `@tc_egress(<zone>)` blocks of an endpoints
                           zone, with the comments above and between
                           them

There is no `include` statement and the language does not change: the
compiler assembles the files into one text and compiles that. The text
is the files one after the other, `main.fw` first and then the zone
files in the order `main.fw` declares their zones (a `zone` or an
`endpoints` line), never by name. A file that does not end with a new
line is given one, except the last. Assembly is therefore exact:
splitting a file (`split`) and assembling the parts gives the file back
byte for byte, so it compiles to the same program and its digest -- the
policy id a drop event carries -- is the same.

Order matters: the order of the blocks is part of what the compiler
emits. A policy whose blocks are not in the order of their zones'
declarations cannot be split as it is; `split` refuses it and says how
to order it. The one shape without declarations, a single
`@xdp(<interface>)` block, is a `main.fw` with no declaration and one
zone file.

Every error names the file it is in and the line in that file.
"""
from __future__ import annotations

import dataclasses
import re
from pathlib import Path

from . import parser
from .errors import FwlError, FwlException, FwlWarning, Span

MAIN = "main.fw"
ZONES = "zones"
# A zone's name as the grammar has it (IDENTIFIER), and short enough
# for a file name.
_ZONE_NAME = r"[a-z_][a-z0-9_]{0,63}"
ZONE_FILE = re.compile(rf"^{ZONES}/({_ZONE_NAME})\.fw$")
# What one file and all of them together may hold: a policy is
# kilobytes, and `fd` holds a request to the same bounds.
MAX_FILE_BYTES = 4 * 1024 * 1024
MAX_TOTAL_BYTES = 8 * 1024 * 1024
# The declarations whose order is the order of the zone files.
_DECL = re.compile(rf"^[ \t]*(zone|endpoints)[ \t]+({_ZONE_NAME})\b")
# The first line of a block.
_HOOK = re.compile(rf"^[ \t]*@(xdp|tc_ingress|tc_egress)[ \t]*\("
                   rf"[ \t]*({_ZONE_NAME})[ \t]*\)")
_COMMENT = re.compile(r"^[ \t]*#")
_LINE_REF = re.compile(r"\bline (\d+)\b")


class LayoutError(FwlException):
  """A policy directory that is not one: a file of the wrong name, a
  block in the wrong file, an order the files cannot hold."""

  def __init__(self, message: str, file: str | None = None,
               line: int | None = None):
    super().__init__(FwlError(
      category="layout", message=message,
      span=Span(line=line, column=1) if line else None, file=file))


def zone_file(zone: str) -> str:
  """The name of the file holding `zone`'s blocks."""
  return f"{ZONES}/{zone}.fw"


def file_zone(name: str) -> str | None:
  """The zone a file name is for, or None for `main.fw` or a name that
  is not a zone file's."""
  m = ZONE_FILE.match(name)
  return m.group(1) if m else None


def is_policy_file(name: str) -> bool:
  """True for `main.fw` and `zones/<zone>.fw`, and nothing else."""
  return name == MAIN or file_zone(name) is not None


def declared_zones(main_text: str) -> list[str]:
  """The zones `main.fw` declares, in the order it declares them."""
  out: list[str] = []
  for line in main_text.split("\n"):
    m = _DECL.match(line)
    if m and m.group(2) not in out:
      out.append(m.group(2))
  return out


def order(files: dict[str, str]) -> list[str]:
  """The names of `files` in the order they are assembled.

  Raises LayoutError for a name that is not a policy file's, a missing
  `main.fw`, and a zone file `main.fw` declares no zone for.
  """
  for name in files:
    if not is_policy_file(name):
      raise LayoutError(
        f"{name} is not a file of a policy directory: it holds "
        f"{MAIN} and {ZONES}/<zone>.fw, one per zone, and nothing else",
        file=name)
  if MAIN not in files:
    raise LayoutError(
      f"there is no {MAIN}: a policy directory has one, with the zones' "
      f"declarations, the tables and the helpers", file=MAIN)
  declared = declared_zones(files[MAIN])
  zone_names = sorted(file_zone(n) for n in files if n != MAIN)
  stray = [z for z in zone_names if z not in declared]
  if stray and declared:
    raise LayoutError(
      f"{MAIN} declares no zone {stray[0]}: a zone file's zone is "
      f"declared in {MAIN} (`zone {stray[0]} = [...]` or `endpoints "
      f"{stray[0]}`), and the declarations' order is the files' order",
      file=zone_file(stray[0]))
  if stray and len(stray) > 1:
    raise LayoutError(
      f"{MAIN} declares no zone, so the policy is the one block of an "
      f"interface; {zone_file(stray[0])} and {zone_file(stray[1])} are "
      f"two. Declare the zones in {MAIN}", file=zone_file(stray[1]))
  ordered = [MAIN] + [zone_file(z) for z in declared if z in zone_names]
  return ordered + [zone_file(z) for z in stray]


@dataclasses.dataclass(frozen=True)
class Segment:
  """One file's place in the assembled text."""
  name: str
  # 1-based line of the assembled text the file's first line is on.
  first_line: int
  # How many lines of the assembled text are the file's.
  lines: int


@dataclasses.dataclass(frozen=True)
class Assembled:
  """The text the compiler reads, and where each file of it is."""
  text: str
  segments: tuple[Segment, ...]

  def locate(self, line: int) -> tuple[str, int]:
    """The file and its own line for line `line` of the text."""
    last = None
    for seg in self.segments:
      if seg.lines == 0:
        continue
      if seg.first_line <= line < seg.first_line + seg.lines:
        return seg.name, line - seg.first_line + 1
      last = seg
    if last is None:
      return MAIN, line
    # Past the end (the parser's "end of input"): the last file's end.
    return last.name, line - last.first_line + 1

  def names(self) -> list[str]:
    """The files, in their order."""
    return [s.name for s in self.segments]


def _line_count(text: str) -> int:
  if not text:
    return 0
  return text.count("\n") + (0 if text.endswith("\n") else 1)


def assemble(files: dict[str, str]) -> Assembled:
  """Put `files` (name to text) together, in `order`.

  Each file is the text it holds; one that does not end with a new line
  is given one, but the last.
  """
  names = order(files)
  total = 0
  for name in names:
    size = len(files[name].encode("utf-8"))
    if size > MAX_FILE_BYTES:
      raise LayoutError(
        f"{name} is {size} bytes: a policy file is at most "
        f"{MAX_FILE_BYTES} bytes", file=name)
    total += size
  if total > MAX_TOTAL_BYTES:
    raise LayoutError(
      f"the policy is {total} bytes: at most {MAX_TOTAL_BYTES} in all")
  parts: list[str] = []
  segments: list[Segment] = []
  line = 1
  for i, name in enumerate(names):
    text = files[name]
    if text and not text.endswith("\n") and i + 1 < len(names):
      text += "\n"
    n = _line_count(text)
    segments.append(Segment(name=name, first_line=line, lines=n))
    parts.append(text)
    line += n
  return Assembled(text="".join(parts), segments=tuple(segments))


def read_dir(path: Path) -> dict[str, str]:
  """The policy files of directory `path`: `main.fw` and every
  `zones/*.fw`. A `.fw` file anywhere else in it is refused rather than
  left out, since a file that looks like policy and is not compiled is
  a rule nobody enforces."""
  files: dict[str, str] = {}
  for p in sorted(path.rglob("*.fw")):
    name = p.relative_to(path).as_posix()
    if not is_policy_file(name):
      raise LayoutError(
        f"{name} is not compiled: a policy directory holds {MAIN} and "
        f"{ZONES}/<zone>.fw, one per zone. Move it into one of them, or "
        f"out of {path}", file=name)
    files[name] = p.read_text(encoding="utf-8")
  if MAIN not in files:
    raise LayoutError(f"{path} has no {MAIN}", file=MAIN)
  return files


def assemble_dir(path: Path) -> Assembled:
  """`assemble(read_dir(path))`."""
  return assemble(read_dir(path))


def check_layout(assembled: Assembled, program) -> None:
  """Raise LayoutError when what was parsed is not where its file says:
  a block in `main.fw` or in another zone's file, a declaration, table
  or helper outside `main.fw`, or a zone file with no block of its
  zone."""
  seen: set[str] = set()
  for zp in program.programs:
    if zp.implied:
      continue
    name, line = assembled.locate(zp.hook.span.line)
    want = zone_file(zp.zone_name)
    hook = f"@{zp.hook.kind}({zp.zone_name})"
    if name != want:
      raise LayoutError(
        f"{hook} is a block of zone {zp.zone_name}, and its file is "
        f"{want}", file=name, line=line)
    seen.add(name)
  outside = [(d.span, f"zone {d.name}") for d in program.zones]
  outside += [(d.span, f"endpoints {d.name}") for d in program.endpoints]
  outside += [(d.span, f"table {d.name}") for d in program.tables]
  outside += [(d.span, f"table {d.name}") for d in program.table_aliases]
  outside += [(d.span, f"def {d.name}") for d in program.helpers]
  for span, what in outside:
    name, line = assembled.locate(span.line)
    if name != MAIN:
      raise LayoutError(
        f"`{what}` is declared in a zone's file: declarations, tables "
        f"and helpers go in {MAIN}", file=name, line=line)
  for seg in assembled.segments:
    if seg.name != MAIN and seg.name not in seen:
      raise LayoutError(
        f"{seg.name} holds no block of zone {file_zone(seg.name)}: give "
        f"it its block, or remove the file", file=seg.name)


def _qualify(message: str, assembled: Assembled) -> str:
  """`line N` in a message, as the file and line it is."""
  def one(m: re.Match) -> str:
    name, line = assembled.locate(int(m.group(1)))
    return f"line {line} of {name}"
  return _LINE_REF.sub(one, message)


def locate_error(error: FwlError, assembled: Assembled) -> FwlError:
  """`error` with its file and the line in that file."""
  if error.file is not None:
    return error
  message = _qualify(error.message, assembled)
  if error.span is None:
    return dataclasses.replace(error, message=message)
  name, line = assembled.locate(error.span.line)
  return dataclasses.replace(
    error, message=message, file=name,
    span=Span(line=line, column=error.span.column))


def locate_warning(warning: FwlWarning, assembled: Assembled) -> FwlWarning:
  """`warning` with its file and the line in that file."""
  if warning.span is None or warning.file is not None:
    return warning
  name, line = assembled.locate(warning.span.line)
  return dataclasses.replace(
    warning, message=_qualify(warning.message, assembled), file=name,
    span=Span(line=line, column=warning.span.column))


def parse(assembled: Assembled):
  """Parse the assembled text and hold it to the layout. Errors name
  their file."""
  try:
    program = parser.parse(assembled.text)
  except FwlException as exc:
    raise FwlException(locate_error(exc.error, assembled)) from exc
  check_layout(assembled, program)
  return program


def _cut_lines(text: str) -> list[str]:
  """`text` as lines that keep their new line, cut at `\\n` only, as
  the parser counts lines."""
  return re.findall(r"[^\n]*\n|[^\n]+$", text)


def split(text: str) -> dict[str, str]:
  """The files of a policy directory for the one-file policy `text`.

  `main.fw` is everything above the first block; each zone file starts
  with the comment lines directly above its zone's first block and runs
  to the next zone's. `assemble` of the result is `text`, byte for
  byte. Raises FwlException when `text` does not parse, and LayoutError
  when its blocks are not in the order of their zones' declarations
  (or a zone's blocks are not together), which the files could not
  keep.
  """
  program = parser.parse(text)
  lines = _cut_lines(text)
  # Each block's first line, 0-based, in the order of the text.
  starts: list[tuple[int, str]] = []
  for zp in sorted(program.programs, key=lambda z: z.hook.span.line):
    at = zp.hook.span.line - 1
    if at >= len(lines) or not _HOOK.match(lines[at]):
      raise LayoutError(
        f"@{zp.hook.kind}({zp.zone_name}) does not start its line: put "
        f"the block's header on a line of its own first",
        line=zp.hook.span.line)
    starts.append((at, zp.zone_name))
  # Where each zone's part begins: its first block, with the comments
  # directly above it.
  cuts: list[tuple[int, str]] = []
  for at, zone in starts:
    if cuts and cuts[-1][1] == zone:
      continue
    if any(z == zone for _, z in cuts):
      raise LayoutError(
        f"the blocks of zone {zone} are not together: another zone's "
        f"block is between them. Put a zone's blocks one after the "
        f"other first", line=at + 1)
    first = at
    previous_end = cuts[-1][0] + 1 if cuts else 0
    while first > previous_end and _COMMENT.match(lines[first - 1]):
      first -= 1
    cuts.append((first, zone))
  declared = declared_zones("".join(lines[:cuts[0][0]]) if cuts else text)
  in_text = [z for _, z in cuts]
  if declared:
    missing = [z for z in in_text if z not in declared]
    if missing:
      raise LayoutError(
        f"zone {missing[0]} has a block and no declaration: declare it "
        f"(`zone {missing[0]} = [...]`) above the first block first")
    want = [z for z in declared if z in in_text]
    if want != in_text:
      raise LayoutError(
        f"the blocks are in the order {', '.join(in_text)} and their "
        f"zones are declared in the order {', '.join(want)}: the files "
        f"are put together in the order of the declarations, so order "
        f"the blocks (or the declarations) the same way first")
  elif len(in_text) > 1:
    raise LayoutError(
      "the policy declares no zone and has more than one block: declare "
      "the zones first")
  out: dict[str, str] = {MAIN: "".join(lines[:cuts[0][0]])}
  for i, (first, zone) in enumerate(cuts):
    end = cuts[i + 1][0] if i + 1 < len(cuts) else len(lines)
    out[zone_file(zone)] = "".join(lines[first:end])
  return out


def join(files: dict[str, str]) -> str:
  """The one-file policy of a directory's files."""
  return assemble(files).text


def write_dir(path: Path, files: dict[str, str]) -> None:
  """Write `files` under `path`, making `zones/`."""
  for name, text in files.items():
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
