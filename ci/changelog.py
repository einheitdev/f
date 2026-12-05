#!/usr/bin/env python3
"""CHANGELOG.md, held to what a release needs of it.

The changelog is kept in the Keep a Changelog 1.1.0 form
(https://keepachangelog.com/en/1.1.0/): `## [Unreleased]`, then one
`## [X.Y.Z] - YYYY-MM-DD` section per release, newest first, and a link
reference per version at the bottom. The release branch moves the
Unreleased entries into the release's section (docs/releasing.md); this
refuses a release whose section, date or link reference is missing,
whose section does not link its notes, or whose changelog has a
relative link to a file the tree does not have.

  ci/changelog.py --version X.Y.Z        # exit 1 on a problem
"""
import argparse
import datetime
import pathlib
import re
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_links  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
PATH = "CHANGELOG.md"
REPO_URL = "https://github.com/einheitdev/f"

_SECTION = re.compile(r"^## \[([^\]]+)\](.*)$", re.M)
_DATED = re.compile(r"^ - (\d{4}-\d{2}-\d{2})\s*$")
_REFDEF = re.compile(r"^\s{0,3}\[([^\]]+)\]:\s+<?(\S+?)>?\s*$", re.M)

def sections(text):
  """{label: (rest of the heading line, section body)} per `## [label]`.

  The body runs to the next `## ` heading or the link references.
  """
  out = {}
  heads = list(_SECTION.finditer(text))
  for i, m in enumerate(heads):
    end = heads[i + 1].start() if i + 1 < len(heads) else len(text)
    body = text[m.end():end]
    more = re.search(r"^## ", body, re.M)
    if more:
      body = body[:more.start()]
    out[m.group(1)] = (m.group(2), body)
  return out

def link_refs(text):
  """{lowercased label: URL} for every link reference definition."""
  return {m.group(1).lower(): m.group(2) for m in _REFDEF.finditer(text)}

def release_url_ok(url, version):
  """Whether `url` is the compare view ending at vX.Y.Z, or the tag's
  release page for the first release."""
  tag = re.escape(f"v{version}")
  base = re.escape(REPO_URL)
  return bool(re.fullmatch(rf"{base}/compare/v\d+\.\d+\.\d+\.\.\.{tag}", url)
              or re.fullmatch(rf"{base}/releases/tag/{tag}", url))

def problems(text, version):
  """What the changelog `text` lacks for release `version` (X.Y.Z)."""
  out = []
  found = sections(text)
  if version not in found:
    return [f"no '## [{version}] - YYYY-MM-DD' section"]
  rest, body = found[version]
  m = _DATED.match(rest)
  if not m:
    out.append(f"'## [{version}]' is not followed by ' - YYYY-MM-DD'")
  else:
    try:
      datetime.date.fromisoformat(m.group(1))
    except ValueError:
      out.append(f"'## [{version}]': {m.group(1)} is not a date")
  notes = f"docs/RELEASE_v{version}.md"
  if f"]({notes})" not in body:
    out.append(f"the [{version}] section does not link {notes}")
  url = link_refs(text).get(version.lower())
  if url is None:
    out.append(f"no link reference '[{version}]: "
               f"{REPO_URL}/compare/vA.B.C...v{version}'")
  elif not release_url_ok(url, version):
    out.append(f"link reference [{version}]: {url} is neither "
               f"{REPO_URL}/compare/...v{version} nor "
               f"{REPO_URL}/releases/tag/v{version}")
  return out

def check(version, root=REPO):
  """Every problem of `root`'s CHANGELOG.md for release `version`:
  the release's own entries and every relative link in the file."""
  path = root / PATH
  if not path.exists():
    return [f"no {PATH}"]
  out = problems(path.read_text(encoding="utf-8"), version)
  return out + check_links.check_file(path, root)

def main(argv=None):
  """Check the changelog for one release."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--version", required=True, help="X.Y.Z")
  ap.add_argument("--root", type=pathlib.Path, default=REPO)
  args = ap.parse_args(argv)
  found = check(args.version, args.root.resolve())
  for p in found:
    print(f"{PATH}: {p}", file=sys.stderr)
  if found:
    return 1
  print(f"{PATH}: [{args.version}] is dated, linked and its links "
        f"resolve")
  return 0

if __name__ == "__main__":
  sys.exit(main())
