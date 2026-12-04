#!/usr/bin/env python3
"""Check the relative links and anchors in the repo's markdown.

Every markdown file git tracks is read. Each relative link must name a
file or directory inside the repo, and each `#anchor` must name a
heading of the target (or of the same file), slugged as GitHub slugs
headings. Links with a scheme (https:, mailto:) are not fetched.

  python3 ci/check_links.py          # exit 1 and one line per break
"""
import argparse
import pathlib
import re
import subprocess
import sys
import urllib.parse

REPO = pathlib.Path(__file__).resolve().parent.parent

_FENCE = re.compile(r"^\s*(```|~~~)")
_HEADING = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_INLINE_CODE = re.compile(r"(`+)(.+?)\1")
# [text](target "title") and ![alt](target); the text may hold one
# level of brackets ([`a[0]`](x)).
_LINK = re.compile(r"!?\[(?:[^\[\]]|\[[^\]]*\])*\]\(\s*<?([^)\s>]+)>?"
                   r"(?:\s+\"[^\"]*\")?\s*\)")
_REFDEF = re.compile(r"^\s{0,3}\[[^\]]+\]:\s+<?(\S+?)>?(?:\s|$)")
_HTML_ID = re.compile(r"<a\s+(?:name|id)=\"([^\"]+)\"", re.I)
_SCHEME = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*:")

def strip_code(text):
  """Markdown text with fenced blocks blanked and inline code removed,
  line count kept, so links inside code are not links."""
  out = []
  fenced = False
  for line in text.split("\n"):
    if _FENCE.match(line):
      fenced = not fenced
      out.append("")
      continue
    out.append("" if fenced else _INLINE_CODE.sub("", line))
  return out

def slug(heading):
  """GitHub's anchor for a heading's text: the rendered text lowercased,
  everything but letters, digits, `_`, `-` and spaces dropped, spaces
  made `-`."""
  text = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", heading)
  # HTML tags go, but `<table>` inside a code span is text.
  parts = _INLINE_CODE.split(text)
  out = []
  i = 0
  while i < len(parts):
    out.append(re.sub(r"<[^>]+>", "", parts[i]).replace("*", ""))
    if i + 2 < len(parts):
      out.append(parts[i + 2])
    i += 3
  text = "".join(out).strip().lower()
  text = re.sub(r"[^\w\- ]", "", text)
  return text.replace(" ", "-")

def anchors(text):
  """Every anchor a markdown text defines: its headings' slugs, with
  GitHub's -1, -2 for repeats, and explicit <a name/id> targets."""
  seen = {}
  out = set()
  fenced = False
  for line in text.split("\n"):
    if _FENCE.match(line):
      fenced = not fenced
      continue
    if fenced:
      continue
    out.update(_HTML_ID.findall(line))
    m = _HEADING.match(line)
    if not m:
      continue
    base = slug(m.group(2))
    n = seen.get(base, 0)
    seen[base] = n + 1
    out.add(base if n == 0 else f"{base}-{n}")
  return out

def links(text):
  """(line number, target) for every link outside code."""
  out = []
  for i, line in enumerate(strip_code(text), 1):
    for m in _LINK.finditer(line):
      out.append((i, m.group(1)))
    m = _REFDEF.match(line)
    if m:
      out.append((i, m.group(1)))
  return out

def check_file(path, root, read=None):
  """The broken links of one markdown file, as messages."""
  read = read or (lambda p: p.read_text(encoding="utf-8"))
  text = read(path)
  rel = path.relative_to(root).as_posix()
  problems = []
  cache = {}

  def anchors_of(p):
    if p not in cache:
      cache[p] = anchors(read(p))
    return cache[p]
  for line, target in links(text):
    if _SCHEME.match(target) or target.startswith("//"):
      continue
    where, _, frag = target.partition("#")
    where = urllib.parse.unquote(where)
    frag = urllib.parse.unquote(frag)
    if where:
      dest = (path.parent / where).resolve()
    else:
      dest = path
    try:
      dest.relative_to(root)
    except ValueError:
      problems.append(f"{rel}:{line}: {target}: leaves the repo")
      continue
    if not dest.exists():
      problems.append(f"{rel}:{line}: {target}: no such file")
      continue
    if frag and dest.is_file() and dest.suffix == ".md":
      if frag.lower() not in anchors_of(dest):
        problems.append(f"{rel}:{line}: {target}: no such anchor")
  return problems

def markdown_files(root):
  """The markdown files git tracks under root."""
  out = subprocess.run(["git", "ls-files", "-z", "*.md"], cwd=root,
                       check=True, capture_output=True).stdout
  return [root / p for p in out.decode().split("\0") if p]

def main(argv=None):
  """Check every tracked markdown file; exit 1 on any broken link."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--root", type=pathlib.Path, default=REPO)
  args = ap.parse_args(argv)
  root = args.root.resolve()
  problems = []
  for path in markdown_files(root):
    if path.exists():
      problems += check_file(path, root)
  for p in problems:
    print(p)
  return 1 if problems else 0

if __name__ == "__main__":
  sys.exit(main())
