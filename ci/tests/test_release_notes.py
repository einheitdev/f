"""ci/release_notes.py: the release page's links, absolute at the tag.

v0.13.0's release page linked `install.md`, `../LICENSE` and the rest
relatively; GitHub resolved them without `docs/`, and every one was a
404.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402
import release_notes  # noqa: E402

URL = "https://github.com/einheitdev/f/blob/v1.2.3"

def _rw(text):
  return release_notes.rewrite(text, "v1.2.3")

def test_a_neighbour_gains_docs():
  assert _rw("[install](install.md)") == f"[install]({URL}/docs/install.md)"

def test_an_anchor_is_kept():
  assert _rw("[x](kubernetes.md#with-helm)") == (
    f"[x]({URL}/docs/kubernetes.md#with-helm)")

def test_the_repository_root_is_reached():
  assert _rw("[MIT](../LICENSE) and [s](../SECURITY.md)") == (
    f"[MIT]({URL}/LICENSE) and [s]({URL}/SECURITY.md)")

def test_an_anchor_alone_names_the_notes():
  assert _rw("See [Upgrading](#upgrading-from-0120).") == (
    f"See [Upgrading]({URL}/docs/RELEASE_v1.2.3.md#upgrading-from-0120).")

def test_absolute_links_are_left_alone():
  text = "[a](https://example.com/x.md) [m](mailto:a@b.c)"
  assert _rw(text) == text

def test_code_is_left_alone():
  text = "`[a](a.md)` and\n```\n[b](b.md)\n```\n"
  assert _rw(text) == text

def test_a_link_with_code_in_its_text_is_one_link():
  assert _rw("[`kubectl f`](kubernetes.md) `x`") == (
    f"[`kubectl f`]({URL}/docs/kubernetes.md) `x`")

def test_a_reference_definition():
  assert _rw("[k]: kubernetes.md") == f"[k]: {URL}/docs/kubernetes.md"

def test_problems_name_a_relative_link_and_a_missing_file(tmp_path):
  (tmp_path / "docs").mkdir()
  (tmp_path / "docs" / "install.md").write_text("# i\n")
  body = (f"[a]({URL}/docs/install.md) [b]({URL}/docs/gone.md) "
          "[c](left.md)")
  found = release_notes.problems(body, "v1.2.3", tmp_path)
  assert len(found) == 2
  assert "gone.md: no such file" in found[0]
  assert "left.md: still relative" in found[1]

def test_every_published_notes_file_rewrites_cleanly():
  """Each docs/RELEASE_v*.md would make a release page whose links all
  name files in this tree."""
  repo = Path(release_notes.REPO)
  notes = sorted(repo.glob("docs/RELEASE_v*.md"))
  assert notes
  for path in notes:
    tag = path.stem.removeprefix("RELEASE_")
    body = release_notes.rewrite(path.read_text(encoding="utf-8"), tag)
    assert release_notes.problems(body, tag, repo) == [], path.name

def test_main_writes_the_body(tmp_path):
  (tmp_path / "docs").mkdir()
  (tmp_path / "docs" / "RELEASE_v1.2.3.md").write_text("[i](install.md)")
  (tmp_path / "docs" / "install.md").write_text("# i\n")
  out = tmp_path / "body.md"
  assert release_notes.main(["--tag", "v1.2.3", "--root", str(tmp_path),
                             "-o", str(out)]) == 0
  assert out.read_text() == f"[i]({URL}/docs/install.md)"
  assert release_notes.main(["--tag", "v1.2.3", "--root", str(tmp_path),
                             "--check"]) == 0

def test_main_refuses_a_broken_link(tmp_path):
  (tmp_path / "docs").mkdir()
  (tmp_path / "docs" / "RELEASE_v1.2.3.md").write_text("[g](gone.md)")
  assert release_notes.main(["--tag", "v1.2.3", "--root",
                             str(tmp_path), "--check"]) == 1

def test_tag_check_refuses_a_release_without_notes(monkeypatch, tmp_path):
  monkeypatch.setattr(build, "read_version", lambda: "9.9.9")
  opts = build.Options(build_root=tmp_path, dist=tmp_path / "dist",
                       release_tag="v9.9.9")
  with pytest.raises(build.StepFailed, match="no release notes"):
    build.step_tag_check(None, opts)
