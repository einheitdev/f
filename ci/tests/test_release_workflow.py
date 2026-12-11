"""The release workflow publishes every file docs/install.md lists.

The workflow cannot run here; what it asks of ci/build.py can be read
from it, and what that leaves in dist/ is ci/build.py's own and tested
in test_build.py. 0.17.0's split into six packages and a core source
tarball is why: one step out of order and the tag publishes a release
without the core's source, or a SHA256SUMS that does not cover it.
"""
import shlex
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402

WORKFLOW = build.REPO / ".github" / "workflows" / "release.yml"
def packages_job():
  """The release workflow's `packages` job."""
  return yaml.safe_load(WORKFLOW.read_text())["jobs"]["packages"]
def build_steps(job):
  """The steps of each `ci/build.py` command the job runs, in order."""
  found = []
  for step in job["steps"]:
    script = step.get("run", "").replace("\\\n", " ")
    for line in script.splitlines():
      argv = shlex.split(line)
      if argv[:2] == ["python3", "ci/build.py"]:
        found.append([a for a in argv[2:] if not a.startswith("-")
                      and a in [*build.STEPS, "all"]])
  return found
def test_every_artifact_is_made_before_the_checksums():
  """package writes SHA256SUMS over dist/, so whatever else goes to
  dist/ (the chart, the core's source tarball) comes before it."""
  made = [s for steps in build_steps(packages_job()) for s in steps]
  assert "package" in made
  for step in ("chart", "dist-core"):
    assert step in made, step
    assert made.index(step) < made.index("package"), step
def test_the_release_uploads_all_of_dist():
  """Every file in dist/ is an asset, and a missing one fails it."""
  release = [s for s in packages_job()["steps"]
             if s.get("uses", "").startswith("softprops/action-gh-release")]
  assert len(release) == 1
  assert release[0]["with"]["files"] == "dist/*"
  assert release[0]["with"]["fail_on_unmatched_files"] is True
def test_the_checksums_cover_the_packages_and_the_core_source(tmp_path):
  names = [f"{p}_0.17.0-1_amd64.deb" for p in build.PACKAGES]
  names += [build.core_tarball_name("0.17.0"),
            "f-firewall-0.17.0-Linux.tar.gz",
            "fwl-0.17.0-py3-none-any.whl", "f-0.17.0.tgz"]
  for name in names:
    (tmp_path / name).write_text(name)
  build.write_checksums(tmp_path)
  listed = [line.split("  ", 1)[1] for line in
            (tmp_path / "SHA256SUMS").read_text().splitlines()]
  assert sorted(listed) == sorted(names)
