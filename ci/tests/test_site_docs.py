"""ci/site_docs.py: what is published, where, and how each kind of
link is rewritten for the website."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import site_docs  # noqa: E402

BLOB = "https://github.com/einheitdev/f/blob/master"
TREE = "https://github.com/einheitdev/f/tree/master"

PATHS = ["docs/README.md", "docs/install.md", "docs/performance.md",
         "docs/fwl/README.md", "docs/fwl/01-first-policy.md",
         "docs/howto/forward-a-port.md", "docs/design/README.md",
         "docs/RELEASE_v0.15.0.md", "docs/releasing.md", "CHANGELOG.md"]

FILES = {"docs/img/chart.png", "deploy/kind/kind.yaml", "LICENSE",
         "docs/perf-data/run.json", *PATHS}
DIRS = {"docs", "docs/fwl", "docs/howto", "docs/design", "deploy",
        "deploy/monitoring", "docs/img"}

def linker():
  """A Linker over the PATHS tree, with no filesystem."""
  placed = site_docs.placement(PATHS)
  return site_docs.Linker(placed, lambda p: p in FILES or p in DIRS,
                          lambda p: p in DIRS)

def test_what_is_published_and_where():
  """Design notes, release notes and the working-on-f documents stay
  off; performance moves to the benchmarks; the changelog joins the
  docs."""
  assert site_docs.placement(PATHS) == {
    "docs/README.md": "docs/README.md",
    "docs/install.md": "docs/install.md",
    "docs/performance.md": "benchmarks/performance.md",
    "docs/fwl/README.md": "docs/fwl/README.md",
    "docs/fwl/01-first-policy.md": "docs/fwl/01-first-policy.md",
    "docs/howto/forward-a-port.md": "docs/howto/forward-a-port.md",
    "CHANGELOG.md": "docs/changelog.md",
  }

def test_routes():
  """A README is its directory's page; number prefixes are kept."""
  r = site_docs.route
  assert r("docs/README.md") == "/docs/"
  assert r("docs/fwl/README.md") == "/docs/fwl/"
  assert r("docs/fwl/01-first-policy.md") == "/docs/fwl/01-first-policy/"
  assert r("benchmarks/performance.md") == "/benchmarks/performance/"

def test_links_between_published_pages():
  """Within an instance a relative .md link (Docusaurus resolves it);
  into the other instance, the page's route."""
  t = linker().target
  assert t("install.md#apt", "docs/README.md") == "install.md#apt"
  assert t("../install.md", "docs/fwl/01-first-policy.md") == (
    "../install.md")
  assert t("performance.md#cni", "docs/install.md") == (
    "/benchmarks/performance/#cni")
  assert t("install.md", "docs/performance.md") == "/docs/install/"
  assert t("../CHANGELOG.md", "docs/README.md") == "changelog.md"
  assert t("docs/install.md", "CHANGELOG.md") == "install.md"

def test_directories():
  """A directory with a README is that page; one without is its
  generated index; one not published is GitHub's tree view."""
  t = linker().target
  assert t("fwl/", "docs/README.md") == "fwl/README.md"
  assert t("howto/", "docs/README.md") == "/docs/howto/"
  assert t("../deploy/monitoring", "docs/install.md") == (
    f"{TREE}/deploy/monitoring")

def test_unpublished_files_go_to_github():
  """Source files and excluded documents keep working, on GitHub."""
  t = linker().target
  assert t("../deploy/kind/kind.yaml", "docs/install.md") == (
    f"{BLOB}/deploy/kind/kind.yaml")
  assert t("RELEASE_v0.15.0.md#known-limits", "docs/README.md") == (
    f"{BLOB}/docs/RELEASE_v0.15.0.md#known-limits")
  assert t("docs/RELEASE_v0.15.0.md", "CHANGELOG.md") == (
    f"{BLOB}/docs/RELEASE_v0.15.0.md")
  assert t("design/", "docs/README.md") == f"{TREE}/docs/design"
  assert t("perf-data/run.json", "docs/performance.md") == (
    f"{BLOB}/docs/perf-data/run.json")

def test_links_to_a_title_name_the_page():
  """The `# ` heading is the page's title on the site and has no id:
  a link to its anchor goes to the page."""
  placed = site_docs.placement(PATHS)
  titles = {"docs/performance.md": "performance"}
  t = site_docs.Linker(placed, lambda p: p in FILES or p in DIRS,
                       lambda p: p in DIRS, titles.get).target
  assert t("#performance", "docs/performance.md") == "performance.md"
  assert t("performance.md#performance", "docs/install.md") == (
    "/benchmarks/performance/")
  assert t("#other", "docs/performance.md") == "#other"
  assert site_docs.title_anchor("```\n# no\n```\n# Per-form ance\n") == (
    "per-form-ance")

def test_images_are_beside_the_page():
  """docs/img is copied into each instance."""
  t = linker().target
  assert t("img/chart.png", "docs/performance.md") == "img/chart.png"
  assert t("../img/chart.png", "docs/fwl/01-first-policy.md") == (
    "../img/chart.png")

def test_left_alone():
  """External links, anchors, absolute paths and broken links (which
  ci/check_links.py reports) are not touched."""
  t = linker().target
  for link in ("https://x.y/z", "mailto:a@b", "#here", "/abs", "gone.md",
               "../../outside.md"):
    assert t(link, "docs/install.md") == link

def test_page_rewrites_outside_code_only():
  """Fenced blocks and code spans keep their link syntax; the front
  matter points "edit this page" at the file in the repository."""
  text = ("# T\n[a](../LICENSE) `[b](../LICENSE)`\n```\n"
          "[c](../LICENSE)\n```\n[d]: ../LICENSE\n")
  got = linker().page(text, "docs/install.md").split("\n")
  assert got[:3] == [
    "---", "custom_edit_url: https://github.com/einheitdev/f/edit/master/"
    "docs/install.md", "---"]
  assert got[4] == f"[a]({BLOB}/LICENSE) `[b](../LICENSE)`"
  assert got[6] == "[c](../LICENSE)"
  assert got[8] == f"[d]: {BLOB}/LICENSE"

def test_generate(tmp_path):
  """A small tree end to end: pages, images and the overlay written,
  a stale file from the last run gone."""
  root = tmp_path / "repo"
  (root / "docs" / "img").mkdir(parents=True)
  (root / "docs" / "README.md").write_text("# D\n[p](performance.md)\n")
  (root / "docs" / "performance.md").write_text(
    "# P\n![c](img/c.png)\n")
  (root / "docs" / "img" / "c.png").write_bytes(b"png")
  (root / "docs" / "img" / "make.py").write_text("")
  (root / "CHANGELOG.md").write_text("# Changelog\n")
  (root / "site" / "benchmarks").mkdir(parents=True)
  (root / "site" / "benchmarks" / "index.mdx").write_text("# B\n")
  out = tmp_path / "out"
  (out / "docs").mkdir(parents=True)
  (out / "docs" / "stale.md").write_text("")
  site_docs.generate(root, out)
  got = sorted(p.relative_to(out).as_posix()
               for p in out.rglob("*") if p.is_file())
  assert got == ["benchmarks/img/c.png", "benchmarks/index.mdx",
                 "benchmarks/performance.md", "docs/README.md",
                 "docs/changelog.md", "docs/img/c.png"]
  assert "[p](/benchmarks/performance/)" in (
    out / "docs" / "README.md").read_text()
  assert "![c](img/c.png)" in (
    out / "benchmarks" / "performance.md").read_text()

def test_the_repo_generates():
  """The real docs/ is found, and nothing excluded is placed."""
  placed = site_docs.placement(site_docs.candidates(site_docs.REPO))
  assert "docs/README.md" in placed
  assert not any(site_docs.excluded(p) for p in placed)
