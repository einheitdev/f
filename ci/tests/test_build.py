"""ci/build.py decides what CI runs, so it is tested like code.

No compiler and no docker here: every step is driven through a runner
that records the commands and answers them as told.
"""
import re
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

  def run(self, argv, cwd=None, env=None, capture=False, stdin=None):
    """Record, then succeed or raise as configured."""
    text = " ".join(str(a) for a in argv)
    self.calls.append(text)
    self.stdin = stdin
    self.env = env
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
def test_a_tag_that_disagrees_with_version_is_refused(
    tmp_path, monkeypatch):
  """Artifacts named one version must not contain another."""
  monkeypatch.setattr(build, "read_version", lambda: "0.12.0")
  build.step_tag_check(FakeRunner(), opts(tmp_path, release_tag="v0.12.0"))
  with pytest.raises(build.StepFailed, match="does not match"):
    build.step_tag_check(FakeRunner(),
                         opts(tmp_path, release_tag="v999.0.0"))
def test_a_development_version_is_never_released(tmp_path, monkeypatch):
  """Master's X.Y.Z-dev must not be published, even under its own tag."""
  monkeypatch.setattr(build, "read_version", lambda: "0.12.0-dev")
  for tag in ("v0.12.0-dev", "v0.12.0"):
    with pytest.raises(build.StepFailed, match="development version"):
      build.step_tag_check(FakeRunner(), opts(tmp_path, release_tag=tag))
def test_the_repository_version_is_semver():
  """Helm takes the chart's version only as SemVer; CMake the numbers."""
  assert re.fullmatch(r"\d+\.\d+\.\d+(-dev)?", build.read_version())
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
def test_ci_runs_kubectl_fs_tests_and_lints_it(tmp_path):
  """kubectl-f is shipped code: tested and linted with the rest."""
  runner = FakeRunner()
  build.step_test(runner, opts(tmp_path))
  assert any(c.endswith("flake8 deploy ci agent kubectl-f tests/e2e")
             for c in runner.calls)
  assert sum(1 for c in runner.calls if c.endswith("pytest -q -p "
                                                   "no:cacheprovider tests")
             ) >= 3
def test_ci_runs_the_kind_scripts_unit_tests(tmp_path):
  """The kind scripts' parsing and analysis are tested in CI, though
  the scripts need kind and run by hand."""
  runner = FakeRunner()
  build.step_test(runner, opts(tmp_path))
  assert any(c.endswith("pytest -q -p no:cacheprovider tests/e2e")
             for c in runner.calls)
def test_the_chart_is_tested_with_helm_required(tmp_path):
  """The chart's test may not skip in CI for want of helm."""
  runner = FakeRunner()
  helm = tmp_path / "helm"
  chart = build.step_chart(runner, opts(tmp_path, helm=str(helm)))
  text = "\n".join(runner.calls)
  assert f"{helm} lint" in text and "--strict" in text
  assert "tests/test_helm_chart.py" in text
  version = (build.REPO / "VERSION").read_text().strip()
  # At a release commit CHANGELOG.md has VERSION's section, and the
  # package is the copy carrying it as artifacthub.io/changes.
  packaged = build.CHART
  if build.artifacthub_changes(
      (build.REPO / "CHANGELOG.md").read_text(encoding="utf-8"), version):
    packaged = tmp_path / "chart" / "f"
    assert f"{helm} lint {packaged}" in text
  assert (f"package {packaged} --version {version} --app-version "
          f"{version}") in text
  assert chart.name == f"f-{version}.tgz"
def test_the_pytest_run_requires_helm(tmp_path):
  """F_REQUIRE_HELM=1 and HELM reach the chart's tests."""
  seen = []

  class Env(FakeRunner):
    def run(self, argv, cwd=None, env=None, capture=False, stdin=None):
      seen.append(env)
      return super().run(argv, cwd, env, capture, stdin)
  build.step_chart(Env(), opts(tmp_path, helm="/x/helm"))
  env = next(e for e in seen if e)
  assert env == {"HELM": "/x/helm", "F_REQUIRE_HELM": "1"}
CHANGELOG = """# Changelog

## [Unreleased]

### Added

- Not released yet.

## [1.2.0] - 2026-12-01

### Added

- `kubectl f sysdump`: see [the guide](docs/kubernetes.md#x).
- A second thing.

### Fixed

- A fix: "quoted", with a colon.

Full notes: [docs/RELEASE_v1.2.0.md](docs/RELEASE_v1.2.0.md)

## [1.1.0] - 2026-11-01

### Removed

- Older.
"""
def test_artifacthub_changes_are_the_release_s_section():
  """One change per bullet of the release's section, links as text."""
  assert build.artifacthub_changes(CHANGELOG, "1.2.0") == [
    {"kind": "added",
     "description": "`kubectl f sysdump`: see the guide."},
    {"kind": "added", "description": "A second thing."},
    {"kind": "fixed", "description": 'A fix: "quoted", with a colon.'}]
  assert build.artifacthub_changes(CHANGELOG, "1.3.0-dev") == []
def test_the_changes_are_added_to_a_copy_of_the_chart(tmp_path):
  """The copy's Chart.yaml parses to the same chart plus the changes,
  and the chart in the repository is untouched."""
  yaml = pytest.importorskip("yaml")
  before = (build.CHART / "Chart.yaml").read_text()
  changes = build.artifacthub_changes(CHANGELOG, "1.2.0")
  dest = build.chart_with_changes(build.CHART, tmp_path / "f", changes)
  assert (build.CHART / "Chart.yaml").read_text() == before
  got = yaml.safe_load((dest / "Chart.yaml").read_text())
  want = yaml.safe_load(before)
  added = got["annotations"].pop("artifacthub.io/changes")
  assert got == want
  assert yaml.safe_load(added) == changes
  assert (dest / "values.yaml").exists()
  with pytest.raises(build.StepFailed, match="already"):
    build.chart_with_changes(dest, tmp_path / "again", changes)
def test_a_release_packages_the_chart_with_its_changes(tmp_path,
                                                       monkeypatch):
  """At a release the package is the copy, linted too; between
  releases the chart itself."""
  monkeypatch.setattr(build, "read_version", lambda: "0.15.0")
  runner = FakeRunner()
  chart = build.step_chart(runner, opts(tmp_path, helm="/x/helm"))
  copy = tmp_path / "chart" / "f"
  assert f"/x/helm lint {copy} --namespace kube-system --strict" in (
    runner.calls)
  assert any(c.startswith(f"/x/helm package {copy} --version 0.15.0")
             for c in runner.calls)
  assert "artifacthub.io/changes" in (copy / "Chart.yaml").read_text()
  assert chart.name == "f-0.15.0.tgz"
  monkeypatch.setattr(build, "read_version", lambda: "0.16.0-dev")
  runner = FakeRunner()
  build.step_chart(runner, opts(tmp_path / "dev", helm="/x/helm"))
  assert any(c.startswith(f"/x/helm package {build.CHART} ")
             for c in runner.calls)
def test_chart_push_logs_in_with_the_token_on_stdin(tmp_path, monkeypatch):
  """The token is never on a command line, so never echoed."""
  o = opts(tmp_path, helm="/x/helm",
           chart_repo="oci://ghcr.io/einheitdev/charts")
  with pytest.raises(build.StepFailed, match="run chart first"):
    build.step_chart_push(FakeRunner(), o)
  o.dist.mkdir()
  build.chart_file(o).write_bytes(b"x")
  monkeypatch.setenv("F_REGISTRY_USER", "bot")
  monkeypatch.setenv("F_REGISTRY_TOKEN", "s3cret")
  runner = FakeRunner()
  logins = []

  class Rec(FakeRunner):
    def run(self, argv, cwd=None, env=None, capture=False, stdin=None):
      logins.append(stdin)
      return runner.run(argv, cwd, env, capture, stdin)
  build.step_chart_push(Rec(), o)
  assert runner.calls[0] == ("/x/helm registry login ghcr.io --username "
                             "bot --password-stdin")
  assert logins[0] == "s3cret"
  assert not any("s3cret" in c for c in runner.calls)
  assert runner.calls[1].endswith(
    f"push {build.chart_file(o)} oci://ghcr.io/einheitdev/charts")
def test_chart_push_needs_an_oci_repository(tmp_path):
  """A chart pushed nowhere is refused, not a silent success."""
  with pytest.raises(build.StepFailed, match="oci://"):
    build.step_chart_push(FakeRunner(), opts(tmp_path, chart_repo="ghcr.io/x"))
def test_the_pinned_helm_is_checked(tmp_path):
  """A download whose digest is not the pinned one is not run."""
  import io
  import tarfile as tf
  buf = io.BytesIO()
  with tf.open(fileobj=buf, mode="w:gz") as tar:
    data = b"#!/bin/sh\n"
    info = tf.TarInfo("linux-amd64/helm")
    info.size = len(data)
    tar.addfile(info, io.BytesIO(data))
  blob = buf.getvalue()

  class Reply(io.BytesIO):
    def __enter__(self):
      return self

    def __exit__(self, *exc):
      return False
  with pytest.raises(build.StepFailed, match="sha256"):
    build.fetch_helm(tmp_path, "amd64", opener=lambda url: Reply(blob))
  digest = build.hashlib.sha256(blob).hexdigest()
  old = build.HELM_SHA256["amd64"]
  build.HELM_SHA256["amd64"] = digest
  try:
    helm = build.fetch_helm(tmp_path, "amd64", opener=lambda url: Reply(blob))
  finally:
    build.HELM_SHA256["amd64"] = old
  assert helm.read_bytes() == data and helm.stat().st_mode & 0o111
def test_helm_arch():
  """get.helm.sh names architectures as Go does."""
  assert build.helm_arch("x86_64") == "amd64"
  assert build.helm_arch("aarch64") == "arm64"
  with pytest.raises(build.StepFailed):
    build.helm_arch("riscv64")
def test_the_core_source_is_the_firewall_and_not_the_rest():
  """dist-core's selection, on the paths that decide it."""
  tracked = ["CMakeLists.txt", "cmd/fwd.cc", "cmd/fctl.cc",
             "cmd/einheit_f.cc", "src/engine.cc", "src/terminal.cc",
             "src/confd/system_backend.cc", "src/sysconfig/model.cc",
             "src/ssh/files.cc", "src/ssh/pubkey.cc", "include/f/engine.h",
             "include/f/terminal.h", "include/f/confd/x.h",
             "include/f/ssh/files.h", "include/f/ssh/pubkey.h",
             "tests/test_engine_lifecycle.cc", "tests/test_fw_verbs.cc",
             "tests/test_confd_system.cc", "tests/test_ui_pages.cc",
             "tests/support/fake_systemctl.py", "fwl/fwl/cli.py",
             "fwl/tests/unit/test_parser.py",
             "fwl/tests/system/fail_closed_netns.py",
             "adapters/ui/assets/fwl.js", "deploy/f_update.py",
             "deploy/fwl_launcher.py", "deploy/systemd/fd.service",
             "deploy/systemd/einheit-f-ui.service", "docs/man/fwd.1",
             "docs/install.md", "cmake/deps.cmake",
             "cmake/system_deps.cmake"]
  assert build.core_source_files(tracked) == sorted([
      "CMakeLists.txt", "cmd/fwd.cc", "cmd/fctl.cc", "src/engine.cc",
      "src/sysconfig/model.cc", "src/ssh/files.cc", "include/f/engine.h",
      "include/f/ssh/files.h", "tests/test_engine_lifecycle.cc",
      "tests/support/fake_systemctl.py", "fwl/fwl/cli.py",
      "fwl/tests/unit/test_parser.py", "deploy/fwl_launcher.py",
      "deploy/systemd/fd.service", "docs/man/fwd.1",
      "cmake/system_deps.cmake"])
def test_the_core_tarball_is_reproducible(tmp_path):
  """Two tarballs of the same files are the same bytes."""
  src = tmp_path / "src"
  (src / "fwl").mkdir(parents=True)
  (src / "VERSION").write_text("1.2.3\n")
  (src / "fwl" / "run").write_text("#!/bin/sh\n")
  (src / "fwl" / "run").chmod(0o775)
  (src / "fwl" / "VERSION").symlink_to("../VERSION")
  files = ["VERSION", "fwl/VERSION", "fwl/run"]
  a = build.write_core_tarball(tmp_path / "a.tar.gz", files, "1.2.3", 7, src)
  b = build.write_core_tarball(tmp_path / "b.tar.gz", files, "1.2.3", 7, src)
  assert a.read_bytes() == b.read_bytes()
  import tarfile
  with tarfile.open(a) as tar:
    members = {m.name: m for m in tar.getmembers()}
  assert set(members) == {f"f-firewall-core-1.2.3/{f}" for f in files}
  run = members["f-firewall-core-1.2.3/fwl/run"]
  assert (run.mode, run.uid, run.mtime) == (0o755, 0, 7)
  assert members["f-firewall-core-1.2.3/fwl/VERSION"].issym()
def test_the_core_builds_from_its_own_build_depends():
  """The image the offline build runs in installs the control file's
  Build-Depends, and nothing during the build is downloaded."""
  control = (build.CORE_PACKAGING / "debian" / "control").read_text()
  deps = build.build_depends(control)
  assert {"debhelper-compat", "libspdlog-dev", "nlohmann-json3-dev",
          "libcli11-dev", "libgtest-dev", "cppzmq-dev"} <= set(deps)
  assert not [d for d in deps if "(" in d or "<" in d]
  image = build.core_image_dockerfile(control)
  assert "lintian" in image and "nlohmann-json3-dev" in image
def test_the_core_changelog_names_this_version():
  """dpkg-buildpackage looks for the orig tarball of the changelog's
  upstream version, and `core` writes the one of VERSION: the two must
  agree, or the core's package is not built at a release."""
  text = (build.CORE_PACKAGING / "debian" / "changelog").read_text()
  top = re.match(r"f-firewall-core \(([^)]+)\)", text).group(1)
  upstream = top.split(":")[-1].rsplit("-", 1)[0]
  assert upstream == build.debian_version(build.read_version())
def test_the_core_step_runs_without_a_network(tmp_path, monkeypatch):
  monkeypatch.setattr(build, "step_dist_core",
                      lambda runner, o: o.dist / "f-firewall-core-1.tar.gz")
  runner = FakeRunner()
  build.step_core(runner, opts(tmp_path))
  run = [c for c in runner.calls if c.startswith("docker run")][0]
  assert "--network none" in run and "--memory" in run
  assert "-DF_CORE_ONLY=ON" in run
  assert "FETCHCONTENT_FULLY_DISCONNECTED=ON" in run
  assert "build/_deps" in run and "dpkg-buildpackage" in run
  assert "lintian" in run and "--fail-on error" in run
def test_package_needs_every_package_once(tmp_path):
  dist = tmp_path / "dist"
  dist.mkdir()
  for name in build.PACKAGES[:-1]:
    (dist / f"{name}_1-2_amd64.deb").write_text("")
  with pytest.raises(build.StepFailed, match="0 f-firewall .debs"):
    build.package_files(dist)
  (dist / "f-firewall_1-2_amd64.deb").write_text("")
  assert [p.name.split("_")[0] for p in build.package_files(dist)] == \
    list(build.PACKAGES)
def test_deb_smoke_installs_the_core_alone_first(tmp_path):
  dist = tmp_path / "dist"
  dist.mkdir()
  for name in build.PACKAGES:
    (dist / f"{name}_1-2_amd64.deb").write_text("")
  runner = FakeRunner()
  build.step_deb_smoke(runner, opts(tmp_path))
  script = runner.calls[0]
  core = script.index("/dist/f-firewall-core_1-2_amd64.deb")
  assert script.index("fwl compile") > core
  assert script.index("test ! -e /usr/bin/einheit-f") < script.index(
    "/dist/f-cli_1-2_amd64.deb")
def test_the_fuzz_step_builds_and_runs_every_target(tmp_path):
  """Each of f-l7's targets is built under F_FUZZ with the core's own
  libraries, then run for the given time over its seed corpus."""
  runner = FakeRunner()
  build.step_fuzz(runner, opts(tmp_path, fuzz_seconds=7))
  configure = next(c for c in runner.calls if "-DF_FUZZ=ON" in c)
  assert "-DF_CORE_ONLY=ON" in configure
  assert "clang++" in configure
  for target in build.FUZZ_TARGETS:
    run = next(c for c in runner.calls if f"fuzz_l7_{target} " in c
               and "-max_total_time=7" in c)
    assert f"tests/fuzz/corpus/{target}" in run
  assert "fuzz" in build.STEPS
def test_f_l7_is_the_cores():
  """f-l7 ships in f-firewall-core: its library, the fuzz targets and
  corpus ctest replays, and the ruleset its tests read are in the
  core's tarball."""
  tracked = ["src/l7/tls.cc", "include/f/l7/tls.h",
             "tests/fuzz/fuzz_l7_tls.cc", "tests/fuzz/corpus/tls/curl-1.bin",
             "tests/data/l7/l7.json", "tests/test_l7_tls.cc"]
  assert build.core_source_files(tracked) == sorted(tracked)
def test_the_shipped_name_lists_are_the_cores():
  """The fqdn files the core installs in /usr/share/f/tables are in the
  core's tarball."""
  tracked = ["deploy/tables/ech_public_names.txt",
             "deploy/tables/doh_resolver_names.txt"]
  assert build.core_source_files(tracked) == sorted(tracked)
