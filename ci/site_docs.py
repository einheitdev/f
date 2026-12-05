#!/usr/bin/env python3
"""The website's documentation, generated from docs/ and CHANGELOG.md.

docs/ is the only copy of f's documentation. The website
(site/, Docusaurus) does not keep its own: before every build this
writes a copy into site/.generated/, which git ignores, with each
relative link made to work on the website:

  a published page       -> the same page on the site (a relative .md
                            link Docusaurus resolves, or the page's
                            route when it is in the other section)
  an image in docs/img   -> the copy beside the page
  anything else in the   -> https://github.com/einheitdev/f/blob/master/
  repository                (tree/ for a directory)

Not published (each link to one goes to GitHub instead): the design
notes, the per-release notes (the changelog is published and links
to them), and the documents about working on f itself. See EXCLUDE.

performance.md and conformance.md are published under /benchmarks/
with the hand-written overview in site/benchmarks/; CHANGELOG.md as
/docs/changelog/.

  python3 ci/site_docs.py                 # write site/.generated/
  python3 ci/site_docs.py --out DIR       # somewhere else
"""
import argparse
import fnmatch
import pathlib
import posixpath
import re
import shutil
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import check_links  # noqa: E402
import release_notes  # noqa: E402

REPO = pathlib.Path(__file__).resolve().parent.parent
GITHUB = "https://github.com/einheitdev/f"
REF = "master"

# Repository paths (fnmatch patterns) that stay off the site.
EXCLUDE = (
  # Historical design notes, kept in the repository for their
  # reasoning; superseded by the pages that describe what was built.
  "docs/design/*",
  # Each release's notes. The changelog is on the site and links to
  # them on GitHub, where the release pages also carry them.
  "docs/RELEASE_v*.md",
  # About developing f, not using it (docs/README.md, "Working on f").
  "docs/F_DEVELOPMENT_METHODOLOGY.md",
  "docs/releasing.md",
)

# Where a published file goes when not at its own path under docs/,
# relative to the output directory. The first path component is the
# Docusaurus docs instance (docs/ or benchmarks/).
PLACE = {
  "docs/performance.md": "benchmarks/performance.md",
  "docs/conformance.md": "benchmarks/conformance.md",
  "CHANGELOG.md": "docs/changelog.md",
}

# Each instance's URL path on the site.
ROUTES = {"docs": "/docs/", "benchmarks": "/benchmarks/"}

# Hand-written pages copied in as they are: site directory -> instance.
OVERLAYS = {"site/benchmarks": "benchmarks"}

# Image types copied beside the pages; every instance gets them, so a
# page links its image relatively wherever it is published.
IMAGES = (".png", ".svg", ".jpg", ".jpeg", ".gif")

def excluded(path):
  """Whether the repository path `path` stays off the site."""
  return any(fnmatch.fnmatch(path, pat) for pat in EXCLUDE)

def placement(paths):
  """{repository path: output path} for the markdown that is published.

  `paths` are repository-relative posix paths of the candidates:
  docs/**/*.md and CHANGELOG.md.
  """
  out = {}
  for path in paths:
    if excluded(path):
      continue
    if path in PLACE:
      out[path] = PLACE[path]
    elif path.startswith("docs/") and path.endswith(".md"):
      out[path] = path
  return out

def route(output_path):
  """The URL of a published page, from its output path."""
  instance, _, rest = output_path.partition("/")
  rest = rest[:-len(".md")]
  if rest == "README" or rest.endswith("/README"):
    rest = rest[:-len("README")]
  elif rest:
    rest += "/"
  return ROUTES[instance] + rest

def directory_routes(placed):
  """{repository directory: URL} for directories under docs/ whose
  pages are published but which have no README.md: the sidebar gives
  each a generated index at that URL (site/sidebars.ts)."""
  out = {}
  for repo_path, out_path in placed.items():
    directory = posixpath.dirname(repo_path)
    instance = out_path.partition("/")[0]
    if (directory.startswith("docs/") and repo_path == out_path
        and f"{directory}/README.md" not in placed):
      out[directory] = f"{ROUTES[instance]}{directory[len('docs/'):]}/"
  return out

def title_anchor(text):
  """The GitHub anchor of a markdown text's first `# ` heading, or None.

  Docusaurus renders that heading as the page's title, without an id,
  so a link to it has to name the page instead.
  """
  fenced = False
  for line in text.split("\n"):
    if check_links._FENCE.match(line):
      fenced = not fenced
    elif not fenced and line.startswith("# "):
      return check_links.slug(line[2:].strip())
  return None

class Linker:
  """Rewrites the links of published pages for the site."""

  def __init__(self, placed, exists, is_dir, title=lambda path: None,
               github=GITHUB, ref=REF):
    """`placed` is placement()'s map; `exists` and `is_dir` answer for
    a repository path, and `title` gives a published page's
    title_anchor() (injected so tests need no tree)."""
    self.placed = placed
    self.title = title
    self.dirs = directory_routes(placed)
    self.exists = exists
    self.is_dir = is_dir
    self.blob = f"{github}/blob/{ref}"
    self.tree = f"{github}/tree/{ref}"

  def target(self, link, source):
    """`link`, found in the repository file `source`, as the published
    copy of `source` must say it."""
    if link.startswith("#") and link[1:] == self.title(source):
      return posixpath.basename(self.placed[source])
    if (check_links._SCHEME.match(link) or link.startswith("//")
        or link.startswith("#") or link.startswith("/")):
      return link
    where, sep, frag = link.partition("#")
    path = posixpath.normpath(
      posixpath.join(posixpath.dirname(source), where))
    if path == ".." or path.startswith("../"):
      return link
    here = self.placed[source]
    if self.is_dir(path):
      if f"{path}/README.md" in self.placed:
        path = f"{path}/README.md"
      elif path in self.dirs:
        return self.dirs[path] + sep + frag
      else:
        return f"{self.tree}/{path}" + sep + frag
    if path in self.placed:
      if frag and frag == self.title(path):
        sep = frag = ""
      there = self.placed[path]
      if there.partition("/")[0] == here.partition("/")[0]:
        rel = posixpath.relpath(there, posixpath.dirname(here))
        return rel + sep + frag
      return route(there) + sep + frag
    if (path.startswith("docs/img/") and path.endswith(IMAGES)
        and self.exists(path)):
      instance = here.partition("/")[0]
      copy = f"{instance}/img/{path[len('docs/img/'):]}"
      return posixpath.relpath(copy, posixpath.dirname(here)) + sep + frag
    if self.exists(path):
      return f"{self.blob}/{path}" + sep + frag
    return link

  def line(self, text, source):
    """One line outside code with every link target rewritten."""
    spans = []

    def mask(m):
      spans.append(m.group(0))
      return f"\0{len(spans) - 1}\0"

    def sub(m):
      return m.group(1) + self.target(m.group(2), source)
    text = check_links._INLINE_CODE.sub(mask, text)
    text = release_notes._INLINE.sub(sub, text)
    text = release_notes._REFDEF.sub(sub, text)
    return re.sub("\0(\\d+)\0", lambda m: spans[int(m.group(1))], text)

  def page(self, text, source):
    """A published page's text: front matter that points "edit this
    page" at the real file, then the text with its links rewritten.
    Fenced code is left as it is."""
    out = ["---", f"custom_edit_url: {GITHUB}/edit/{REF}/{source}", "---"]
    fenced = False
    for line in text.split("\n"):
      if check_links._FENCE.match(line):
        fenced = not fenced
        out.append(line)
        continue
      out.append(line if fenced else self.line(line, source))
    return "\n".join(out)

def candidates(root):
  """Repository-relative paths of the markdown that may be published."""
  paths = [p.relative_to(root).as_posix()
           for p in sorted((root / "docs").rglob("*.md"))]
  if (root / "CHANGELOG.md").exists():
    paths.append("CHANGELOG.md")
  return paths

def generate(root, out):
  """Write the site's generated pages for the tree at `root` into
  `out`, replacing what was there. Returns the {repository path: output
  path} map of what was published."""
  placed = placement(candidates(root))
  titles = {p: title_anchor((root / p).read_text(encoding="utf-8"))
            for p in placed}
  linker = Linker(placed, lambda p: (root / p).exists(),
                  lambda p: (root / p).is_dir(), titles.get)
  if out.exists():
    shutil.rmtree(out)
  for repo_path, out_path in placed.items():
    text = (root / repo_path).read_text(encoding="utf-8")
    dest = out / out_path
    dest.parent.mkdir(parents=True, exist_ok=True)
    dest.write_text(linker.page(text, repo_path), encoding="utf-8")
  for instance in ROUTES:
    for image in sorted((root / "docs" / "img").glob("*")):
      if image.suffix in IMAGES:
        dest = out / instance / "img" / image.name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(image, dest)
  for site_dir, instance in OVERLAYS.items():
    src = root / site_dir
    if src.is_dir():
      shutil.copytree(src, out / instance, dirs_exist_ok=True)
  return placed

def main(argv=None):
  """Generate the site's documentation."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--root", type=pathlib.Path, default=REPO)
  ap.add_argument("--out", type=pathlib.Path, default=None,
                  help="Default: <root>/site/.generated")
  args = ap.parse_args(argv)
  root = args.root.resolve()
  out = args.out or root / "site" / ".generated"
  placed = generate(root, out)
  print(f"site_docs: {len(placed)} pages into {out}")
  return 0

if __name__ == "__main__":
  sys.exit(main())
