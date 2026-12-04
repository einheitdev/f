"""Links to f's documentation for the version that is running.

A hint a person reads in a terminal points at a page they can open: a
pipx install of kubectl-f has no `docs/` beside it, and the page of
another release may say something else. A release links its own tag;
a development build (X.Y.Z-dev) links master.
"""

from kubectl_f import __version__

REPO = "https://github.com/einheitdev/f"

def ref(version=__version__):
  """The git ref whose docs describe `version`: its tag, or master."""
  v = (version or "").strip()
  if not v or v == "unknown" or "-" in v:
    return "master"
  return f"v{v}"

def url(page, anchor="", version=__version__):
  """The URL of `page` (`kubernetes.md`, or a path under docs/), at
  `anchor` when given."""
  page = page.removeprefix("docs/")
  link = f"{REPO}/blob/{ref(version)}/docs/{page}"
  return f"{link}#{anchor}" if anchor else link
