"""Links to f's documentation for the agent's own release.

What the agent says in its log, its Events and `/status` is read by
someone with no checkout: a hint names a page they can open, at the
release they run (its tag), or master for a development build.
"""

REPO = "https://github.com/einheitdev/f"

def _version():
  from f_agent import status  # noqa: PLC0415 - status imports this module
  return status.agent_version()

def ref(version=None):
  """The git ref whose docs describe `version` (default: this agent's):
  its tag, or master."""
  v = (version if version is not None else _version() or "").strip()
  if not v or v == "unknown" or "-" in v:
    return "master"
  return f"v{v}"

def url(page, anchor="", version=None):
  """The URL of `page` (`kubernetes.md`, or a path under docs/), at
  `anchor` when given."""
  page = page.removeprefix("docs/")
  link = f"{REPO}/blob/{ref(version)}/docs/{page}"
  return f"{link}#{anchor}" if anchor else link
