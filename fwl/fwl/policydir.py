"""A policy written as a directory: `main.fw` and the files it imports.

A box's policy is one compilation unit. It may be written as one file
(`rules.fw`) or as a directory whose `main.fw` names the other files it
is made of, one `import` line each:

  # main.fw
  zone wan = [eth0]
  zone lan = [eth1]
  import "office.fw"
  import "servers/web.fw"

The compiler assembles the files into one text and compiles that: the
text is `main.fw` with each import line replaced by the text of the
file it names, so the order is the order the lines are written in, and
a file may hold anything that is valid where its import line is (a
zone's blocks, several zones' blocks, tables, helpers). A file put in
place of an import line that does not end with a new line is given one,
unless nothing of `main.fw` follows the line. Only `main.fw` imports,
each file once, and every `.fw` file of the directory is imported: a
file that looks like policy and is not compiled is a rule nobody
enforces.

A `main.fw` with no import line is the older form, read as it always
was: `main.fw` and `zones/<zone>.fw`, one file per zone, put together in
the order `main.fw` declares their zones (a `zone` or an `endpoints`
line), never by name; each zone file holds its zone's blocks and
nothing else. It is the same as a `main.fw` that ends with the import
lines of its zone files in that order, and that is what `split` now
writes. The two forms do not mix: once `main.fw` imports one file, it
imports all of them.

Assembly is exact: splitting a file (`split`) and assembling the parts
gives the file back byte for byte, so it compiles to the same program
and its digest -- the policy id a drop event carries -- is the same.

Order matters: the order of the blocks is part of what the compiler
emits. A policy whose blocks are not in the order of their zones'
declarations cannot be split as it is; `split` refuses it and says how
to order it. The one shape without declarations, a single
`@xdp(<interface>)` block, is a `main.fw` that imports one file.

Every error names the file it is in and the line in that file.
"""
from __future__ import annotations

import dataclasses
import os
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
# A file a policy directory may hold: at most this many directories
# deep, this long in all and in each part of its path.
MAX_PATH_BYTES = 255
MAX_PART_BYTES = 64
MAX_PATH_PARTS = 8
# One part of a file's path: letters, digits, `_`, `-` and `.`, not
# starting with `.` (no `..`, no hidden file) or `-` (never an option).
_PART = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.-]*$")
# The declarations whose order is the order of the zone files.
_DECL = re.compile(rf"^[ \t]*(zone|endpoints)[ \t]+({_ZONE_NAME})\b")
# The first line of a block.
_HOOK = re.compile(rf"^[ \t]*@(xdp|tc_ingress|tc_egress)[ \t]*\("
                   rf"[ \t]*({_ZONE_NAME})[ \t]*\)")
_COMMENT = re.compile(r"^[ \t]*#")
_LINE_REF = re.compile(r"\bline (\d+)\b")
# An import line: the keyword at the start of the line, the file in
# double quotes, and nothing after it but a comment.
IMPORT = re.compile(r'^import[ \t]+"([^"\n]*)"[ \t]*(#[^\n]*)?\r?\n?$')
# What looks like one, to say what is wrong with it rather than leave
# it to the parser.
_IMPORT_LIKE = re.compile(r'^[ \t]*import[ \t]*["\']')


class LayoutError(FwlException):
  """A policy directory that is not one: a file of the wrong name, a
  block in the wrong file, an order the files cannot hold."""

  def __init__(self, message: str, file: str | None = None,
               line: int | None = None):
    super().__init__(FwlError(
      category="layout", message=message,
      span=Span(line=line, column=1) if line else None, file=file))


def zone_file(zone: str) -> str:
  """The name of the file holding `zone`'s blocks in the older form."""
  return f"{ZONES}/{zone}.fw"


def file_zone(name: str) -> str | None:
  """The zone a file name is for, or None for `main.fw` or a name that
  is not a zone file's."""
  m = ZONE_FILE.match(name)
  return m.group(1) if m else None


def path_error(name: str) -> str | None:
  """Why `name` cannot be a file of a policy directory, or None.

  A name is relative to the directory, `/` between its parts, and ends
  in `.fw`; each part is letters, digits, `_`, `-` and `.`, and starts
  with neither `.` nor `-` (so no `.` or `..`, no hidden file).
  """
  if not name:
    return "a file needs a name"
  if name.startswith("/"):
    return f"{name} is an absolute path: name the file from the policy " \
           f"directory, as in `servers/web.fw`"
  if len(name.encode("utf-8")) > MAX_PATH_BYTES:
    return f"{name} is longer than {MAX_PATH_BYTES} bytes"
  if not name.endswith(".fw"):
    return f"{name} does not end in .fw: a policy file does"
  parts = name.split("/")
  if len(parts) > MAX_PATH_PARTS:
    return f"{name} is more than {MAX_PATH_PARTS - 1} directories deep"
  for part in parts:
    if part in (".", ".."):
      return f"{name} leaves the policy directory or names it twice: " \
             f"no `.` or `..` in a policy file's path"
    if not part or len(part.encode("utf-8")) > MAX_PART_BYTES or \
        not _PART.match(part) or part == ".fw":
      return f"{name} is not a name a policy file can have: each part of " \
             f"the path is at most {MAX_PART_BYTES} letters, digits, `_`, " \
             f"`-` and `.`, starting with a letter, digit or `_`"
  return None


def is_policy_file(name: str) -> bool:
  """True for a name a file of a policy directory may have: `main.fw`
  or a path `path_error` takes."""
  return path_error(name) is None


@dataclasses.dataclass(frozen=True)
class Import:
  """One import line of `main.fw`."""
  path: str
  # 1-based line of `main.fw`.
  line: int


def import_lines(main_text: str, file: str = MAIN) -> list[Import]:
  """The import lines of `main_text`, in order.

  Raises LayoutError for a line that looks like an import and is not
  one, and for a path `path_error` refuses or that is `main.fw`.
  """
  out: list[Import] = []
  for i, line in enumerate(_cut_lines(main_text), start=1):
    m = IMPORT.match(line)
    if m is None:
      if _IMPORT_LIKE.match(line):
        raise LayoutError(
          'an import line is `import "<file>.fw"` at the start of a line, '
          "with nothing after it but a comment", file=file, line=i)
      continue
    path = m.group(1)
    why = path_error(path)
    if why is not None:
      raise LayoutError(why, file=file, line=i)
    if path == MAIN:
      raise LayoutError(
        f"{MAIN} cannot import itself", file=file, line=i)
    out.append(Import(path=path, line=i))
  return out


def has_imports(main_text: str) -> bool:
  """True when `main_text` has an import line (well formed or not)."""
  return any(IMPORT.match(line) or _IMPORT_LIKE.match(line)
             for line in _cut_lines(main_text))


def import_line(path: str) -> str:
  """The line that imports `path`."""
  return f'import "{path}"\n'


def declared_zones(main_text: str) -> list[str]:
  """The zones `main.fw` declares, in the order it declares them."""
  out: list[str] = []
  for line in main_text.split("\n"):
    m = _DECL.match(line)
    if m and m.group(2) not in out:
      out.append(m.group(2))
  return out


def _implicit_order(files: dict[str, str]) -> list[str]:
  """The older form's order: `main.fw`, then the zone files in the
  order of their declarations."""
  for name in files:
    if name != MAIN and file_zone(name) is None:
      raise LayoutError(
        f"{name} is not compiled: {MAIN} imports nothing, so the policy "
        f"is {MAIN} and {ZONES}/<zone>.fw, one per zone. Import it "
        f'(`import "{name}"` in {MAIN}, and then every other file too), '
        f"or move or remove it", file=name)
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
  ordered = [zone_file(z) for z in declared if z in zone_names]
  return ordered + [zone_file(z) for z in stray]


def _explicit_imports(files: dict[str, str]) -> list[Import]:
  """`main.fw`'s imports, held to the rules: each file there, once, and
  every file imported."""
  imports = import_lines(files[MAIN])
  for name in sorted(files):
    if name == MAIN:
      continue
    for i, line in enumerate(_cut_lines(files[name]), start=1):
      if IMPORT.match(line) or _IMPORT_LIKE.match(line):
        raise LayoutError(
          f"only {MAIN} imports: an imported file imports nothing, so "
          f"move this line into {MAIN}", file=name, line=i)
  seen: dict[str, int] = {}
  for imp in imports:
    if imp.path in seen:
      raise LayoutError(
        f"{imp.path} is imported twice, at line {seen[imp.path]} and "
        f"here: a file is one place in the policy", file=MAIN,
        line=imp.line)
    seen[imp.path] = imp.line
    if imp.path not in files:
      raise LayoutError(
        f"{MAIN} imports {imp.path}, and there is no such file in the "
        f"policy directory", file=MAIN, line=imp.line)
  for name in sorted(files):
    if name == MAIN or name in seen:
      continue
    raise LayoutError(
      f"{name} is not compiled: {MAIN} imports its files and does not "
      f'import this one. Import it (`import "{name}"` in {MAIN}) or move '
      f"or remove it", file=name)
  return imports


def order(files: dict[str, str]) -> list[str]:
  """The names of `files` in the order they are assembled: `main.fw`,
  then the files it imports (or, in the older form, its zone files).

  Raises LayoutError for a name that is not a policy file's, a missing
  `main.fw`, and a file the rules leave out or cannot place.
  """
  for name in files:
    if name == MAIN:
      continue
    why = path_error(name)
    if why is not None:
      raise LayoutError(why, file=name)
  if MAIN not in files:
    raise LayoutError(
      f"there is no {MAIN}: a policy directory has one, with the zones' "
      f"declarations, the tables and the helpers", file=MAIN)
  if has_imports(files[MAIN]):
    return [MAIN] + [i.path for i in _explicit_imports(files)]
  return [MAIN] + _implicit_order(files)


@dataclasses.dataclass(frozen=True)
class Segment:
  """One run of a file's lines in the assembled text. `main.fw` is cut
  into several where it imports."""
  name: str
  # 1-based line of the assembled text the run's first line is on.
  first_line: int
  # How many lines of the assembled text are the run's.
  lines: int
  # The file's own line of the run's first line.
  file_line: int = 1


@dataclasses.dataclass(frozen=True)
class Assembled:
  """The text the compiler reads, and where each file of it is."""
  text: str
  segments: tuple[Segment, ...]
  # True when `main.fw` imports its files; False for the older form,
  # whose files are held to their zones (`check_layout`).
  explicit: bool = False
  # Every file, in the order of `order`, those with no line too.
  files: tuple[str, ...] = ()

  def locate(self, line: int) -> tuple[str, int]:
    """The file and its own line for line `line` of the text."""
    last = None
    for seg in self.segments:
      if seg.lines == 0:
        continue
      if seg.first_line <= line < seg.first_line + seg.lines:
        return seg.name, line - seg.first_line + seg.file_line
      last = seg
    if last is None:
      return MAIN, line
    # Past the end (the parser's "end of input"): the last file's end.
    return last.name, line - last.first_line + last.file_line

  def line_of(self, name: str, line: int) -> int:
    """The line of the text that is line `line` of file `name`, or 0
    (an import line, or no such line)."""
    for seg in self.segments:
      if seg.name == name and \
          seg.file_line <= line < seg.file_line + max(seg.lines, 1):
        return seg.first_line + line - seg.file_line
    return 0

  def names(self) -> list[str]:
    """The files, in their order, each once."""
    if self.files:
      return list(self.files)
    out: list[str] = []
    for s in self.segments:
      if s.name not in out:
        out.append(s.name)
    return out


def _line_count(text: str) -> int:
  if not text:
    return 0
  return text.count("\n") + (0 if text.endswith("\n") else 1)


def _check_sizes(files: dict[str, str], names: list[str]) -> None:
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


def _assemble_explicit(files: dict[str, str]) -> Assembled:
  """`main.fw` with each import line replaced by its file."""
  imports = {i.line: i.path for i in _explicit_imports(files)}
  _check_sizes(files, [MAIN] + list(imports.values()))
  main_lines = _cut_lines(files[MAIN])
  parts: list[str] = []
  segments: list[Segment] = []
  line = 1
  run_start = 0
  run_text = ""

  def close_run() -> None:
    nonlocal line, run_text
    n = _line_count(run_text)
    if n:
      segments.append(Segment(name=MAIN, first_line=line, lines=n,
                              file_line=run_start + 1))
      parts.append(run_text)
      line += n
    run_text = ""

  for i, text in enumerate(main_lines):
    path = imports.get(i + 1)
    if path is None:
      if not run_text:
        run_start = i
      run_text += text
      continue
    close_run()
    body = files[path]
    if body and not body.endswith("\n") and i + 1 < len(main_lines):
      body += "\n"
    n = _line_count(body)
    segments.append(Segment(name=path, first_line=line, lines=n))
    parts.append(body)
    line += n
  close_run()
  return Assembled(text="".join(parts), segments=tuple(segments),
                   explicit=True,
                   files=(MAIN,) + tuple(imports.values()))


def assemble(files: dict[str, str]) -> Assembled:
  """Put `files` (name to text) together.

  With import lines in `main.fw`, it is `main.fw` with each replaced by
  its file. Without, the older form: the files one after the other in
  `order`, each that does not end with a new line given one, but the
  last.
  """
  names = order(files)
  if has_imports(files[MAIN]):
    return _assemble_explicit(files)
  _check_sizes(files, names)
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
  return Assembled(text="".join(parts), segments=tuple(segments),
                   files=tuple(names))


def _inside(path: Path, root: Path) -> bool:
  """True when `path`, links followed, is `root` or under it."""
  try:
    path.resolve().relative_to(root.resolve())
  except (ValueError, OSError):
    return False
  return True


def read_dir(path: Path) -> dict[str, str]:
  """The policy files of directory `path`: every `.fw` file in it, at
  any depth. A `.fw` file whose name a policy file cannot have, or a
  link to a file or directory out of `path`, is refused rather than
  left out, since a file that looks like policy and is not compiled is
  a rule nobody enforces. `assemble` holds the names to `main.fw`."""
  files: dict[str, str] = {}
  for top, dirs, names in os.walk(path, followlinks=False):
    here = Path(top)
    for d in list(dirs):
      if (here / d).is_symlink() and not _inside(here / d, path):
        name = (here / d).relative_to(path).as_posix()
        raise LayoutError(
          f"{name} is a link out of the policy directory: what is "
          f"compiled is in {path}", file=name)
    dirs.sort()
    for n in sorted(names):
      if not n.endswith(".fw"):
        continue
      p = here / n
      name = p.relative_to(path).as_posix()
      if p.is_symlink() and not _inside(p, path):
        raise LayoutError(
          f"{name} is a link out of the policy directory: what is "
          f"compiled is in {path}", file=name)
      if not p.is_file():
        continue
      if name != MAIN:
        why = path_error(name)
        if why is not None:
          raise LayoutError(
            f"{name} is not compiled: {why}. Rename it, or move it out "
            f"of {path}", file=name)
      files[name] = p.read_text(encoding="utf-8")
  if MAIN not in files:
    raise LayoutError(f"{path} has no {MAIN}", file=MAIN)
  return files


def assemble_dir(path: Path) -> Assembled:
  """`assemble(read_dir(path))`."""
  return assemble(read_dir(path))


def check_layout(assembled: Assembled, program) -> None:
  """In the older form, raise LayoutError when what was parsed is not
  where its file says: a block in `main.fw` or in another zone's file,
  a declaration, table or helper outside `main.fw`, or a zone file with
  no block of its zone. A directory whose `main.fw` imports its files
  says where everything is itself, and is not held to this."""
  if assembled.explicit:
    return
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
        f"{want} ({MAIN} imports nothing, so a zone's blocks are in its "
        f"zone's file)", file=name, line=line)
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

  `main.fw` is everything above the first block, and then an import
  line for each zone's file, `zones/<zone>.fw`, in the order of the
  blocks; each zone file starts with the comment lines directly above
  its zone's first block and runs to the next zone's. `assemble` of the
  result is `text`, byte for byte. Raises FwlException when `text` does
  not parse, and LayoutError when its blocks are not in the order of
  their zones' declarations (or a zone's blocks are not together),
  which the files could not keep.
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
  if not cuts:
    return {MAIN: text}
  declared = declared_zones("".join(lines[:cuts[0][0]]))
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
  head = "".join(lines[:cuts[0][0]])
  out: dict[str, str] = {
    MAIN: head + "".join(import_line(zone_file(z)) for z in in_text)}
  for i, (first, zone) in enumerate(cuts):
    end = cuts[i + 1][0] if i + 1 < len(cuts) else len(lines)
    out[zone_file(zone)] = "".join(lines[first:end])
  return out


def join(files: dict[str, str]) -> str:
  """The one-file policy of a directory's files."""
  return assemble(files).text


def write_dir(path: Path, files: dict[str, str]) -> None:
  """Write `files` under `path`, making the directories they are in."""
  for name, text in files.items():
    target = path / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(text, encoding="utf-8")
