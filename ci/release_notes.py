#!/usr/bin/env python3
"""A release's notes as the GitHub release page shows them.

`docs/RELEASE_vX.Y.Z.md` links to its neighbours relatively
(`install.md`, `../LICENSE`, `#known-limits`), which works in the
repository. On the release page GitHub resolves the same links against
`/<owner>/<repo>/blob/<tag>/`, without `docs/`, so every one of them
was a 404 on v0.13.0's page. This rewrites each relative link outside
code to an absolute URL at the tag:

  install.md     -> https://github.com/einheitdev/f/blob/vX.Y.Z/docs/install.md
  ../LICENSE     -> .../blob/vX.Y.Z/LICENSE
  #known-limits  -> .../blob/vX.Y.Z/docs/RELEASE_vX.Y.Z.md#known-limits

and `--check` refuses notes that would still carry a relative link
afterwards, or a link to a file the tag does not have.

  ci/release_notes.py --tag vX.Y.Z -o notes.md     # the release body
  ci/release_notes.py --tag vX.Y.Z --check         # exit 1 on a problem
"""
import argparse
import pathlib
import posixpath
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_links  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
BASE_URL = "https://github.com/einheitdev/f/blob"

# A link target inside `](...)` or a reference definition, with the
# text around it kept: group 1 is what precedes the target, group 2 the
# target.
_INLINE = re.compile(r"(!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?)([^)\s>]+)")
_REFDEF = re.compile(r"^(\s{0,3}\[[^\]]+\]:\s+<?)(\S+?)(?=>?(?:\s|$))")

def notes_path(tag):
  """Where a release's notes live in the repository, relative to it."""
  return f"docs/RELEASE_{tag}.md"

def absolute(target, tag, notes, base_url=BASE_URL):
  """`target`, a link in the file `notes` (repository-relative), as an
  absolute URL at `tag`; unchanged when it has a scheme already."""
  if check_links._SCHEME.match(target) or target.startswith("//"):
    return target
  where, sep, frag = target.partition("#")
  if where:
    path = posixpath.normpath(
      posixpath.join(posixpath.dirname(notes), where))
  else:
    path = notes
  return f"{base_url}/{tag}/{path}{sep}{frag}"

def _rewrite_line(line, tag, notes, base_url):
  """One line outside code, every link target made absolute."""
  # Code spans are kept as they are: link syntax inside one is text.
  # Each is masked by a placeholder first, so a link whose text holds
  # one ([`a`](b.md)) is still one link.
  spans = []

  def mask(m):
    spans.append(m.group(0))
    return f"\0{len(spans) - 1}\0"
  text = check_links._INLINE_CODE.sub(mask, line)
  text = _INLINE.sub(
    lambda m: m.group(1) + absolute(m.group(2), tag, notes, base_url),
    text)
  text = _REFDEF.sub(
    lambda m: m.group(1) + absolute(m.group(2), tag, notes, base_url),
    text)
  return re.sub("\0(\\d+)\0", lambda m: spans[int(m.group(1))], text)

def rewrite(text, tag, notes=None, base_url=BASE_URL):
  """The notes `text` with every relative link absolute at `tag`.

  Fenced code blocks and code spans are left alone.
  """
  notes = notes or notes_path(tag)
  out = []
  fenced = False
  for line in text.split("\n"):
    if check_links._FENCE.match(line):
      fenced = not fenced
      out.append(line)
      continue
    out.append(line if fenced else
               _rewrite_line(line, tag, notes, base_url))
  return "\n".join(out)

def problems(text, tag, root=REPO, base_url=BASE_URL):
  """What is wrong with rewritten notes: a link left relative, or one
  at the tag that names no file in `root` (the tree being tagged)."""
  out = []
  prefix = f"{base_url}/{tag}/"
  for line, target in check_links.links(text):
    if target.startswith(prefix):
      path = target[len(prefix):].partition("#")[0]
      if not (root / path).exists():
        out.append(f"line {line}: {target}: no such file at {tag}")
    elif not (check_links._SCHEME.match(target)
              or target.startswith("//")):
      out.append(f"line {line}: {target}: still relative")
  return out

def main(argv=None):
  """Write or check one release's notes."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--tag", required=True, help="vX.Y.Z")
  ap.add_argument("--notes", type=pathlib.Path, default=None,
                  help="The notes file (default docs/RELEASE_<tag>.md)")
  ap.add_argument("-o", "--output", type=pathlib.Path, default=None,
                  help="Write the release body here (default stdout)")
  ap.add_argument("--check", action="store_true",
                  help="Only check; exit 1 on any problem")
  ap.add_argument("--root", type=pathlib.Path, default=REPO)
  args = ap.parse_args(argv)
  root = args.root.resolve()
  notes = notes_path(args.tag)
  source = args.notes or root / notes
  if not source.exists():
    print(f"error: {source}: no release notes for {args.tag}",
          file=sys.stderr)
    return 1
  body = rewrite(source.read_text(encoding="utf-8"), args.tag, notes)
  found = problems(body, args.tag, root)
  for p in found:
    print(f"{source}: {p}", file=sys.stderr)
  if found:
    return 1
  if args.check:
    print(f"{source}: every link is absolute at {args.tag}")
    return 0
  if args.output:
    args.output.write_text(body, encoding="utf-8")
  else:
    sys.stdout.write(body)
  return 0

if __name__ == "__main__":
  sys.exit(main())
