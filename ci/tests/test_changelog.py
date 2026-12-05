"""ci/changelog.py: a release's section, date, link and notes link.

`ci/build.py tag-check` refuses a release whose CHANGELOG.md has not
moved the Unreleased entries into a dated section with its compare
link.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402
import changelog  # noqa: E402

URL = "https://github.com/einheitdev/f"

GOOD = f"""# Changelog

## [Unreleased]

### Added

- Something new.

## [1.2.3] - 2026-12-06

### Fixed

- A bug.

Full notes: [docs/RELEASE_v1.2.3.md](docs/RELEASE_v1.2.3.md)

## [1.2.2] - 2026-12-01

### Added

- A feature.

Full notes: [docs/RELEASE_v1.2.2.md](docs/RELEASE_v1.2.2.md)

[unreleased]: {URL}/compare/v1.2.3...HEAD
[1.2.3]: {URL}/compare/v1.2.2...v1.2.3
[1.2.2]: {URL}/releases/tag/v1.2.2
"""

def test_a_good_changelog_has_no_problems():
  assert changelog.problems(GOOD, "1.2.3") == []
  assert changelog.problems(GOOD, "1.2.2") == []

def test_sections_split_at_each_heading():
  found = changelog.sections(GOOD)
  assert list(found) == ["Unreleased", "1.2.3", "1.2.2"]
  assert found["1.2.3"][0] == " - 2026-12-06"
  assert "A bug." in found["1.2.3"][1]
  assert "A feature." not in found["1.2.3"][1]

def test_a_section_ends_at_an_unbracketed_heading():
  text = GOOD.replace("## [1.2.2] - 2026-12-01", "## 1.2.2 - 2026-12-01")
  assert "A feature." not in changelog.sections(text)["1.2.3"][1]

def test_a_release_still_under_unreleased_is_refused():
  text = GOOD.replace("## [1.2.3] - 2026-12-06\n", "")
  assert changelog.problems(text, "1.2.3") == [
    "no '## [1.2.3] - YYYY-MM-DD' section"]

def test_a_section_needs_a_date():
  for heading in ("## [1.2.3]", "## [1.2.3] - December", "## [1.2.3] 2026"):
    text = GOOD.replace("## [1.2.3] - 2026-12-06", heading)
    found = changelog.problems(text, "1.2.3")
    assert len(found) == 1 and "YYYY-MM-DD" in found[0], heading

def test_a_date_that_does_not_exist_is_refused():
  text = GOOD.replace("2026-12-06", "2026-13-40")
  assert changelog.problems(text, "1.2.3") == [
    "'## [1.2.3]': 2026-13-40 is not a date"]

def test_a_section_must_link_its_notes():
  text = GOOD.replace(
    "Full notes: [docs/RELEASE_v1.2.3.md](docs/RELEASE_v1.2.3.md)", "")
  assert changelog.problems(text, "1.2.3") == [
    "the [1.2.3] section does not link docs/RELEASE_v1.2.3.md"]

def test_another_sections_notes_link_does_not_count():
  text = GOOD.replace("(docs/RELEASE_v1.2.3.md)", "(docs/RELEASE_v1.2.2.md)")
  assert changelog.problems(text, "1.2.3") == [
    "the [1.2.3] section does not link docs/RELEASE_v1.2.3.md"]

def test_a_release_needs_its_link_reference():
  text = GOOD.replace(f"[1.2.3]: {URL}/compare/v1.2.2...v1.2.3\n", "")
  found = changelog.problems(text, "1.2.3")
  assert len(found) == 1 and "no link reference '[1.2.3]" in found[0]

def test_the_link_reference_must_end_at_the_tag():
  for url in (f"{URL}/compare/v1.2.2...v1.2.4",
              f"{URL}/compare/v1.2.2...HEAD",
              f"{URL}/releases/tag/v1.2.2",
              "https://example.com/compare/v1.2.2...v1.2.3"):
    text = GOOD.replace(f"{URL}/compare/v1.2.2...v1.2.3", url)
    found = changelog.problems(text, "1.2.3")
    assert len(found) == 1 and "is neither" in found[0], url

def test_release_urls():
  assert changelog.release_url_ok(f"{URL}/compare/v0.9.0...v0.10.0",
                                  "0.10.0")
  assert changelog.release_url_ok(f"{URL}/releases/tag/v0.5.0", "0.5.0")
  assert not changelog.release_url_ok(f"{URL}/compare/v0.9.0...v0.10.0x",
                                      "0.10.0")
  assert not changelog.release_url_ok(f"{URL}/releases/tag/v0.5.0",
                                      "0.5")

def _tree(tmp_path, text, notes=("1.2.3", "1.2.2")):
  """A repository root with CHANGELOG.md and the named notes files."""
  (tmp_path / "docs").mkdir()
  for version in notes:
    (tmp_path / "docs" / f"RELEASE_v{version}.md").write_text("# n\n")
  (tmp_path / "CHANGELOG.md").write_text(text)
  return tmp_path

def test_check_reads_the_file_and_its_links(tmp_path):
  root = _tree(tmp_path, GOOD)
  assert changelog.check("1.2.3", root) == []
  (root / "docs" / "RELEASE_v1.2.2.md").unlink()
  found = changelog.check("1.2.3", root)
  assert len(found) == 1
  assert "docs/RELEASE_v1.2.2.md: no such file" in found[0]

def test_check_without_a_changelog(tmp_path):
  assert changelog.check("1.2.3", tmp_path) == ["no CHANGELOG.md"]

def test_main_exit_status(tmp_path, capsys):
  root = _tree(tmp_path, GOOD)
  assert changelog.main(["--version", "1.2.3", "--root", str(root)]) == 0
  assert changelog.main(["--version", "9.9.9", "--root", str(root)]) == 1
  assert "no '## [9.9.9]" in capsys.readouterr().err

def test_the_repository_changelog_covers_every_release_with_notes():
  """Each docs/RELEASE_vX.Y.Z.md release has its dated, linked section,
  and every relative link in CHANGELOG.md resolves."""
  repo = Path(changelog.REPO)
  versions = [p.stem.removeprefix("RELEASE_v")
              for p in sorted(repo.glob("docs/RELEASE_v*.*.*.md"))]
  assert versions
  text = (repo / changelog.PATH).read_text(encoding="utf-8")
  for version in versions:
    if version not in changelog.sections(text):
      # Notes that reached master without a section (a release branch
      # cut before CHANGELOG.md existed) are tag-check's to refuse at
      # the tag, not this test's.
      continue
    assert changelog.problems(text, version) == [], version
  assert changelog.check_links.check_file(repo / changelog.PATH, repo) == []

def test_the_repository_changelog_starts_with_unreleased():
  text = (Path(changelog.REPO) / changelog.PATH).read_text(encoding="utf-8")
  assert next(iter(changelog.sections(text))) == "Unreleased"
  assert changelog.link_refs(text)["unreleased"].endswith("...HEAD")

def test_tag_check_refuses_a_release_missing_from_the_changelog(
    monkeypatch, tmp_path):
  root = _tree(tmp_path, GOOD.replace("## [1.2.3] - 2026-12-06\n", ""),
               notes=("1.2.3", "1.2.2"))
  monkeypatch.setattr(build, "REPO", root)
  monkeypatch.setattr(build, "read_version", lambda: "1.2.3")
  opts = build.Options(build_root=tmp_path, dist=tmp_path / "dist",
                       release_tag="v1.2.3")
  with pytest.raises(build.StepFailed, match=r"CHANGELOG.md: no '## \[1"):
    build.step_tag_check(None, opts)

def test_tag_check_passes_a_release_in_the_changelog(monkeypatch, tmp_path):
  root = _tree(tmp_path, GOOD)
  monkeypatch.setattr(build, "REPO", root)
  monkeypatch.setattr(build, "read_version", lambda: "1.2.3")
  opts = build.Options(build_root=tmp_path, dist=tmp_path / "dist",
                       release_tag="v1.2.3")
  build.step_tag_check(None, opts)
