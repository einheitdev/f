"""ci/check_links.py: GitHub's slugs, links in code, and the repo's
own markdown, which must have no broken link."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import check_links  # noqa: E402

def test_slugs_follow_github():
  """Punctuation goes, spaces become dashes, code spans keep their text
  (angle brackets included, as text, then dropped as punctuation)."""
  s = check_links.slug
  assert s("FirewallPolicy: policy written in FWL") == (
    "firewallpolicy-policy-written-in-fwl")
  assert s("IPv6 (dual stack and IPv6-only)") == (
    "ipv6-dual-stack-and-ipv6-only")
  assert s("DNS-observed tables — `observe dns_responses into <table>`") \
    == "dns-observed-tables--observe-dns_responses-into-table"
  assert s("Cluster size: 8,000 nodes") == "cluster-size-8000-nodes"
  assert s("A [link](x.md) and **bold**") == "a-link-and-bold"

def test_repeated_headings_are_numbered():
  """The second `## Limits` is #limits-1, as on GitHub."""
  text = "# T\n## Limits\n## Limits\n```\n## not a heading\n```\n"
  assert check_links.anchors(text) == {"t", "limits", "limits-1"}

def test_links_in_code_are_not_links():
  """A fenced block or a code span may show link syntax."""
  text = "[a](a.md)\n```\n[b](b.md)\n```\n`[c](c.md)` [d](d.md#x)\n"
  assert check_links.links(text) == [(1, "a.md"), (5, "d.md#x")]

def test_breaks_are_named(tmp_path):
  """A missing file, a missing anchor and a link out of the repo each
  get a line; a good link and an external one do not."""
  (tmp_path / "docs").mkdir()
  (tmp_path / "docs" / "b.md").write_text("# B\n## Here\n")
  a = tmp_path / "docs" / "a.md"
  a.write_text("# A\n[ok](b.md#here) [self](#a) [web](https://x.y/z)\n"
               "[gone](c.md) [bad](b.md#there) [out](../../x.md)\n")
  got = check_links.check_file(a, tmp_path)
  assert got == ["docs/a.md:3: c.md: no such file",
                 "docs/a.md:3: b.md#there: no such anchor",
                 "docs/a.md:3: ../../x.md: leaves the repo"]

def test_the_repo_has_no_broken_link():
  """Every relative link and anchor in the tracked markdown resolves."""
  root = check_links.REPO
  problems = []
  for path in check_links.markdown_files(root):
    if path.exists():
      problems += check_links.check_file(path, root)
  assert not problems, "\n".join(problems)
