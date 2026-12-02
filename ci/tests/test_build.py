"""ci/build.py decides what CI runs, so it is tested like code.

No compiler and no docker here: every step is driven through a runner
that records the commands and answers them as told.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import build  # noqa: E402
class FakeRunner(build.Runner):
  """Records argv; fails the commands whose text contains a key."""

  def __init__(self, fail=None, output=""):
    """Args: fail maps a substring to an exit code; output is stdout."""
    self.calls = []
    self.fail = fail or {}
    self.output = output

  def run(self, argv, cwd=None, env=None, capture=False):
    """Record, then succeed or raise as configured."""
    text = " ".join(str(a) for a in argv)
    self.calls.append(text)
    for needle, code in self.fail.items():
      if needle in text:
        raise build.StepFailed(f"exit {code}: {text}")
    return self.output if capture else ""
def opts(tmp_path, **kw):
  """Options rooted in a temporary directory."""
  return build.Options(build_root=tmp_path, dist=tmp_path / "dist", **kw)
def test_the_pins_are_used_unless_a_tree_or_repo_is_named(tmp_path):
  """No flags means cmake/frameworks.cmake decides, as in CI."""
  assert build.framework_args(opts(tmp_path)) == []
  args = build.framework_args(opts(tmp_path, cli_repo="/m/cli",
                                   ui_dir=str(tmp_path)))
  assert "-DF_CLI_GIT_REPOSITORY=/m/cli" in args
  assert f"-DF_UI_DIR={tmp_path.resolve()}" in args
def test_each_preset_builds_in_its_own_directory(tmp_path):
  """The tested build and the shipped build never share a cache."""
  runner = FakeRunner()
  ci = build.configure_and_build(runner, opts(tmp_path), "ci")
  rel = build.configure_and_build(runner, opts(tmp_path), "release")
  assert ci != rel
  assert any("--preset ci" in c for c in runner.calls)
  assert any("--preset release" in c for c in runner.calls)
def test_a_local_framework_is_a_build_context_with_its_commit(tmp_path):
  """Without the commit the image's binaries would say `unknown`."""
  runner = FakeRunner(output="abc123def456\n")
  argv, ref = build.image_build_args(
    opts(tmp_path, cli_dir=str(tmp_path)), runner, "compiler")
  text = " ".join(str(a) for a in argv)
  assert f"cli-src={tmp_path.resolve()}" in text
  assert "F_CLI_GIT_SHA=abc123def456" in text
  assert "ui-src" not in text
  assert ref == "f-compiler:dev"
  assert "--load" in argv and "--push" not in argv
def test_a_pushed_image_is_not_loaded(tmp_path):
  """A multi-platform result exists only in the registry."""
  argv, ref = build.image_build_args(
    opts(tmp_path, push=True, platform="linux/amd64,linux/arm64",
         image="ghcr.io/x/f", tag="0.1.0"),
    FakeRunner(), "runtime")
  assert ref == "ghcr.io/x/f:0.1.0"
  assert "--push" in argv and "--load" not in argv
def test_a_single_repo_holds_both_images_by_tag(tmp_path):
  """Docker Hub gets one repository; the compiler is a tag suffix."""
  o = opts(tmp_path, push=True, image="ghcr.io/x/f", tag="0.9.0",
           single_repo=("docker.io/someone/f",))
  runtime, rref = build.image_build_args(o, FakeRunner(), "runtime")
  compiler, cref = build.image_build_args(o, FakeRunner(), "compiler")
  assert rref == "ghcr.io/x/f:0.9.0"
  assert cref == "ghcr.io/x/f-compiler:0.9.0"
  assert "docker.io/someone/f:0.9.0" in runtime
  assert "docker.io/someone/f:0.9.0-compiler" in compiler
  assert "docker.io/someone/f:0.9.0" not in compiler
def test_single_repo_reaches_the_options():
  """The flag is repeatable and lands in Options as a tuple."""
  seen = {}

  def fake_image(runner, opts):
    seen["repos"] = opts.single_repo
  build.STEPS["image"], old = fake_image, build.STEPS["image"]
  try:
    assert build.main(["image", "--single-repo", "a/f",
                       "--single-repo", "b/f"], runner=FakeRunner()) == 0
  finally:
    build.STEPS["image"] = old
  assert seen["repos"] == ("a/f", "b/f")
def test_multi_platform_without_push_is_refused():
  """It would build and then have nowhere to put the result."""
  assert build.main(["image", "--platform", "linux/amd64,linux/arm64"],
                    runner=FakeRunner()) == 2
def test_the_health_probe_must_fail_without_fd(tmp_path):
  """`fctl health` passing with no daemon would be a probe that lies."""
  runner = FakeRunner(fail={"fctl health": 2})
  build.step_image(runner, opts(tmp_path))
  assert any("fwl compile" in c for c in runner.calls)
  with pytest.raises(build.StepFailed, match="passed with no fd"):
    build.step_image(FakeRunner(), opts(tmp_path))
  with pytest.raises(build.StepFailed):
    build.step_image(FakeRunner(fail={"fctl health": 1}), opts(tmp_path))
def test_a_tag_that_disagrees_with_version_is_refused(tmp_path):
  """Artifacts named one version must not contain another."""
  version = (build.REPO / "VERSION").read_text().strip()
  build.step_tag_check(FakeRunner(),
                       opts(tmp_path, release_tag=f"v{version}"))
  with pytest.raises(build.StepFailed, match="does not match"):
    build.step_tag_check(FakeRunner(),
                         opts(tmp_path, release_tag="v999.0.0"))
def test_checksums_are_in_sha256sum_form(tmp_path):
  """`sha256sum -c SHA256SUMS` is how a user checks a download."""
  (tmp_path / "a.deb").write_bytes(b"x")
  build.write_checksums(tmp_path)
  line = (tmp_path / "SHA256SUMS").read_text()
  assert line == ("2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717"
                  "921a4881  a.deb\n")
def test_a_failed_step_stops_the_run_and_says_which(capsys):
  """Exit status is the answer; the step's name is in the message."""
  runner = FakeRunner(fail={"ctest": 8})
  assert build.main(["test", "package"], runner=runner) == 1
  assert "test: FAILED" in capsys.readouterr().err
  assert not any("--preset release" in c for c in runner.calls)
