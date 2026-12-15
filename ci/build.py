#!/usr/bin/env python3
"""Build, test and package f the way CI does, on any machine.

The GitHub workflows (.github/workflows/) are thin: they install the
build dependencies and call this. Everything that decides whether a
commit is good lives here, so it can be run and debugged locally
rather than by pushing and waiting.

  ci/build.py test       configure the `ci` preset, build, run the C++
                         suite, the deploy tests and fwl's pytest
  ci/build.py package    configure the `release` preset, build, and
                         write f's .debs (cmake/package_names.cmake), a
                         tarball and an fwl wheel to dist/, then check
                         the unpacked packages against
                         deploy/manifest.yaml
  ci/build.py deb-smoke  install the core alone on a clean Debian 13 and
                         compile a policy, then all of f
  ci/build.py dist-core  write the core's own source tarball,
                         f-firewall-core-<VERSION>.tar.gz: fwd, fctl and
                         fwl, and nothing of the CLI, the console or
                         their frameworks
  ci/build.py core       from that tarball, in a Debian 13 container
                         with no network: the core's build and tests
                         (nothing fetched), then its Debian package
                         (packaging/debian-core) and lintian
  ci/build.py image      build the runtime and compiler OCI images and
                         run each one's binaries
  ci/build.py chart      lint the Helm chart, hold it to the manifest
                         (deploy/tests/test_helm_chart.py, with a pinned
                         helm) and package it into dist/, at a
                         release with its CHANGELOG.md section as
                         Artifact Hub's artifacthub.io/changes
  ci/build.py chart-push push dist/'s chart to --chart-repo (a release)
  ci/build.py fuzz       f-l7's libFuzzer targets under ASan and UBSan
                         (F_FUZZ, clang, the core's system libraries),
                         each run --fuzz-seconds over its seed corpus
                         (tests/fuzz/corpus); a crash fails the step
  ci/build.py all        test, package, deb-smoke, core and image

The frameworks come from the pins in cmake/frameworks.cmake. For a pin
not yet pushed, point the fetch at a local clone with --cli-repo and
--ui-repo, or build against local trees with --cli-dir and --ui-dir.

Exit status is 0 only when every step passed. A step's failure stops
the run, names the step, and the command's own output is above it.
"""
import argparse
import dataclasses
import hashlib
import os
import platform as host_platform
import re
import shlex
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO / "ci"))
import changelog  # noqa: E402
import release_notes  # noqa: E402
sys.path.insert(0, str(REPO / "deploy"))
# The CTest names that need what a CI runner does not have. The PTY
# suites drive `einheit-f` as root (`apply system` needs the admin
# role), and the storage report reads the real disk of whatever
# machine runs it.
DEFAULT_CTEST_EXCLUDE = "^Pty|^StorageReportTest\\.NoSuppression"
# The clean machine deb-smoke installs onto: the distribution the .deb
# is built for, with nothing of ours on it.
DEB_SMOKE_IMAGE = "debian:trixie-slim"
# f's packages, by component (cmake/package_names.cmake): the core first,
# the metapackage last, which is the order apt is given them.
PACKAGES = ("f-firewall-core", "f-cli", "f-console", "f-appliance",
            "f-kubernetes", "f-firewall")
CORE = PACKAGES[0]
# The core's own source: what fwd, fctl and fwl need to build and test,
# by `git ls-files` pattern. Not the CLI, the console, the frameworks,
# the CNI plugin or anything fetched.
CORE_SOURCES = (
  "CMakeLists.txt", "VERSION", "LICENSE", "README.md", "CHANGELOG.md",
  "cmake/StampVersion.cmake", "cmake/package.cmake",
  "cmake/package_names.cmake", "cmake/package_refuse.cmake",
  "cmake/system_deps.cmake",
  "cmd/fwd.cc", "cmd/fctl.cc", "cmd/f_l7.cc",
  "src/*.cc", "src/sysconfig/*", "src/policy/*", "src/ssh/files.cc",
  "include/f/*.h", "include/f/sysconfig/*", "include/f/policy/*",
  # f-l7's core library, its fuzz targets and seed corpus (replayed by
  # ctest), and the compiled ruleset its tests read.
  "src/l7/*", "include/f/l7/*", "tests/fuzz/*", "tests/data/l7/*",
  "include/f/ssh/files.h", "include/f/lease/lease.h",
  "tests/CMakeLists.txt", "tests/test_*.cc", "tests/support/*",
  "fwl/*",
  "deploy/fwl_launcher.py", "deploy/f_fd_retry.py",
  "deploy/f_datapath_tune.py", "deploy/fd.yaml", "deploy/datapath.yaml",
  "deploy/systemd/fd.service", "deploy/systemd/f-fd-retry.service",
  "deploy/systemd/f-datapath-tune.service", "deploy/sysusers/f.conf",
  "deploy/systemd/f-l7.service",
  # The fqdn name lists the core installs in /usr/share/f/tables
  # (fwl/tests/unit/test_ech_tables.py reads them).
  "deploy/tables/*",
  "deploy/debian/core/*", "docs/man/*",
  # FWL's guide and its specification: fwl's documentation, whose
  # policies fwl's tests compile (fwl/tests/unit/test_docs.py).
  "docs/fwl/*", "docs/FWL_V04_SPEC.md",
)
# What matches a pattern above and is still not the core's: the CLI's,
# the console's, the configuration daemon's and the CNI plugin's own
# sources and tests (tests/CMakeLists.txt, F_NOT_CORE_TESTS), and
# fwl's tests that need root and a kernel.
CORE_EXCLUDE = re.compile(
  r"^(src/(health_probes|probe|terminal)\.cc"
  r"|include/f/(health_probes|probe|terminal)\.h"
  r"|tests/test_(fw_|ui_|lease|cni|terminal|probe|ssh|confd)[^/]*"
  r"|fwl/tests/system/.*)$")
# The helm that tests, packages and pushes the chart: one version,
# fetched from get.helm.sh and checked against these digests (the
# .sha256sum files published beside the archives). CI's Debian has no
# helm package, and a pinned binary renders the same on a workstation
# as in CI, which is the point of deploy/tests/test_helm_chart.py.
HELM_VERSION = "v3.22.1"
HELM_SHA256 = {
  "amd64": "896cf63684a42a723d61c980369d6e588330927deb13676ca0d85006dd6da0ea",
  "arm64": "4c29e286b279d170fa048ddfc3e4e83dcd069ca9c52102766ba672d7149e694d",
}
HELM_URL = "https://get.helm.sh/helm-{version}-linux-{arch}.tar.gz"
CHART = REPO / "deploy" / "helm" / "f"
class StepFailed(Exception):
  """A command a step depends on did not succeed."""
@dataclasses.dataclass
class Options:
  """Everything a step needs to know, from the command line."""
  build_root: Path
  dist: Path
  cli_repo: str = ""
  ui_repo: str = ""
  cli_dir: str = ""
  ui_dir: str = ""
  jobs: int = 0
  fuzz_seconds: int = 120
  ctest_exclude: str = DEFAULT_CTEST_EXCLUDE
  python: str = sys.executable
  image: str = "f"
  tag: str = "dev"
  platform: str = ""
  push: bool = False
  release_tag: str = ""
  single_repo: tuple = ()
  helm: str = ""
  chart_repo: str = ""
class Runner:
  """Runs commands, echoing each one first.

  Injectable so the steps can be tested without a compiler: a test
  passes a Runner subclass that records argv instead of running it.
  """

  def run(self, argv, cwd=None, env=None, capture=False, stdin=None):
    """Run one command; raise StepFailed if it fails.

    Args:
      argv: The command, as a list.
      cwd: Working directory.
      env: Extra environment variables, merged over os.environ.
      capture: Return stdout instead of streaming it.
      stdin: Text for its standard input (never echoed: a secret).

    Returns:
      The command's stdout when `capture`, else "".
    """
    print(f"+ {shlex.join(str(a) for a in argv)}", flush=True)
    full_env = dict(os.environ, **(env or {}))
    proc = subprocess.run([str(a) for a in argv], cwd=cwd, env=full_env,
                          text=True, check=False, input=stdin,
                          stdout=subprocess.PIPE if capture else None)
    if proc.returncode != 0:
      raise StepFailed(
        f"exit {proc.returncode}: {shlex.join(map(str, argv))}")
    return proc.stdout if capture else ""
def framework_args(opts):
  """The -D flags that say where cli and ui come from."""
  args = []
  if opts.cli_dir:
    args.append(f"-DF_CLI_DIR={Path(opts.cli_dir).resolve()}")
  if opts.ui_dir:
    args.append(f"-DF_UI_DIR={Path(opts.ui_dir).resolve()}")
  if opts.cli_repo:
    args.append(f"-DF_CLI_GIT_REPOSITORY={opts.cli_repo}")
  if opts.ui_repo:
    args.append(f"-DF_UI_GIT_REPOSITORY={opts.ui_repo}")
  return args
def configure_and_build(runner, opts, preset):
  """Configure one preset into its own directory under build_root.

  Returns:
    The build directory.
  """
  build_dir = opts.build_root / f"build-{preset}"
  runner.run(["cmake", "--preset", preset, "-S", REPO, "-B", build_dir,
              *framework_args(opts)])
  jobs = ["-j", str(opts.jobs)] if opts.jobs else []
  runner.run(["cmake", "--build", build_dir, *jobs])
  return build_dir
def step_test(runner, opts):
  """The C++ suite, the deployment tests and the compiler's tests."""
  build_dir = configure_and_build(runner, opts, "ci")
  jobs = ["-j", str(opts.jobs or os.cpu_count() or 2)]
  exclude = ["-E", opts.ctest_exclude] if opts.ctest_exclude else []
  runner.run(["ctest", "--test-dir", build_dir, "--output-on-failure",
              "--timeout", "300", *jobs, *exclude])
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider", "tests"],
             cwd=REPO / "deploy", env={"F_BUILD_DIR": str(build_dir)})
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider", "ci/tests"], cwd=REPO)
  runner.run([opts.python, "-m", "flake8", "deploy", "ci", "agent",
              "kubectl-f", "tests/e2e"], cwd=REPO)
  # The kind scripts' parsing and analysis; the scripts themselves need
  # docker and kind, and run by hand (docs/releasing.md).
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider", "tests/e2e"], cwd=REPO)
  # The CNI agent's tests import fwl from the tree beside them.
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider", "tests"], cwd=REPO / "agent")
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider", "tests"], cwd=REPO / "kubectl-f")
  runner.run([opts.python, "-m", "pytest", "-q", "-p",
              "no:cacheprovider"], cwd=REPO / "fwl")
  runner.run([opts.python, "-m", "flake8", "fwl"], cwd=REPO / "fwl")
  return build_dir
def sha256_file(path):
  """Hex SHA-256 of a file."""
  digest = hashlib.sha256()
  with open(path, "rb") as handle:
    for chunk in iter(lambda: handle.read(1 << 20), b""):
      digest.update(chunk)
  return digest.hexdigest()
def write_checksums(dist):
  """SHA256SUMS for every artifact in dist/, in `sha256sum -c` form."""
  lines = [f"{sha256_file(p)}  {p.name}\n"
           for p in sorted(dist.iterdir())
           if p.is_file() and p.name != "SHA256SUMS"]
  (dist / "SHA256SUMS").write_text("".join(lines), encoding="utf-8")
def check_deb_against_manifest(runner, debs):
  """Unpack the .debs into one tree and ask the manifest whether it is
  complete.

  The packages are made from CMake's install rules and an image from
  `f-install stage`; this is the check that they are the same set.
  Host-provided items are "not checked" in a staged root, so complete
  here means every file f ships is in one of the packages.
  """
  import f_install  # noqa: E402 - deploy/ is on the path above
  debs = [debs] if isinstance(debs, Path) else list(debs)
  with tempfile.TemporaryDirectory(prefix="f-deb-") as tmp:
    for deb in debs:
      runner.run(["dpkg-deb", "-x", deb, tmp])
    manifest = f_install.load_manifest(REPO / "deploy" / "manifest.yaml")
    report = f_install.verify(manifest, root=tmp)
    f_install.render_report(report)
    if report.verdict is not f_install.Verdict.COMPLETE:
      raise StepFailed(
        f"{', '.join(d.name for d in debs)} are {report.verdict.value} "
        f"against deploy/manifest.yaml")
def package_files(dist):
  """dist/'s .deb of each of f's packages, in PACKAGES' order; raises
  StepFailed naming the ones that are missing, or doubled."""
  found = []
  for name in PACKAGES:
    debs = sorted(dist.glob(f"{name}_*.deb"))
    if len(debs) != 1:
      raise StepFailed(f"{len(debs)} {name} .debs in {dist}, not one: "
                       f"run package")
    found.append(debs[0])
  return found
def step_package(runner, opts):
  """The .deb, a tarball of the same tree, and the fwl wheel."""
  build_dir = configure_and_build(runner, opts, "release")
  opts.dist.mkdir(parents=True, exist_ok=True)
  for name in PACKAGES:
    for stale in opts.dist.glob(f"{name}_*"):
      stale.unlink()
  for stale in opts.dist.glob("f-firewall-*-Linux.tar.gz"):
    stale.unlink()
  out = build_dir / "_cpack"
  shutil.rmtree(out, ignore_errors=True)
  runner.run(["cpack", "--config", build_dir / "CPackConfig.cmake",
              "-B", out])
  produced = (sorted(p for name in PACKAGES
                     for p in out.glob(f"{name}_*.deb")) +
              sorted(out.glob("f-firewall*.tar.gz")))
  if not produced:
    raise StepFailed("cpack produced no package")
  for artifact in produced:
    shutil.copy2(artifact, opts.dist / artifact.name)
  # A wheel for anyone who wants the compiler in a venv rather than
  # from the package. Built from a copy, as fwl's packaging test does:
  # what reaches a user is never the checkout itself.
  with tempfile.TemporaryDirectory(prefix="fwl-") as tmp:
    src = Path(tmp) / "fwl"
    shutil.copytree(REPO / "fwl", src, symlinks=False,
                    ignore=shutil.ignore_patterns(
                      "__pycache__", "*.egg-info", ".pytest_cache",
                      "tests", "build", "dist"))
    runner.run([opts.python, "-m", "pip", "wheel", "--no-deps",
                "--no-input", "-w", opts.dist, src])
  debs = package_files(opts.dist)
  for deb in debs:
    runner.run(["dpkg-deb", "--info", deb])
    runner.run(["dpkg-deb", "--contents", deb])
  check_deb_against_manifest(runner, debs)
  write_checksums(opts.dist)
  print((opts.dist / "SHA256SUMS").read_text(encoding="utf-8"))
  return build_dir
def git_identity(path, runner):
  """Short commit of a tree, `-dirty` when modified, or ""."""
  try:
    sha = runner.run(["git", "-C", path, "rev-parse", "--short=12",
                      "HEAD"], capture=True).strip()
    dirty = runner.run(["git", "-C", path, "status", "--porcelain",
                        "--untracked-files=no"], capture=True).strip()
  except StepFailed:
    return ""
  return f"{sha}-dirty" if dirty else sha
def image_refs(opts, target):
  """Every name one target is tagged with, the primary one first.

  Under `--image` the compiler is a repository of its own,
  `<image>-compiler`. Each `--single-repo` repository holds both images
  instead, the compiler as `<tag>-compiler`, for a registry where a
  second repository is not free (Docker Hub's organisations).
  """
  compiler = target != "runtime"
  name = f"{opts.image}-compiler" if compiler else opts.image
  refs = [f"{name}:{opts.tag}"]
  suffix = "-compiler" if compiler else ""
  refs += [f"{repo}:{opts.tag}{suffix}" for repo in opts.single_repo]
  return refs
def image_build_args(opts, runner, target):
  """The `docker buildx build` command for one target."""
  refs = image_refs(opts, target)
  argv = ["docker", "buildx", "build", "--target", target]
  for ref in refs:
    argv += ["-t", ref]
  argv += ["--build-arg", f"F_GIT_SHA={git_identity(REPO, runner)}"]
  for ctx, path, arg in (("cli-src", opts.cli_dir, "F_CLI_GIT_SHA"),
                         ("ui-src", opts.ui_dir, "F_UI_GIT_SHA")):
    if path:
      argv += ["--build-context", f"{ctx}={Path(path).resolve()}",
               "--build-arg", f"{arg}={git_identity(path, runner)}"]
  if opts.platform:
    argv += ["--platform", opts.platform]
  # A multi-platform result cannot be loaded into the local daemon,
  # only pushed; a single-platform one is loaded so it can be run.
  argv.append("--push" if opts.push else "--load")
  argv.append(REPO)
  return argv, refs[0]
def step_image(runner, opts):
  """Both images, and each one's binaries run inside it."""
  built = {}
  for target in ("compiler", "runtime"):
    argv, ref = image_build_args(opts, runner, target)
    runner.run(argv)
    built[target] = ref
  if opts.push:
    return built
  run = ["docker", "run", "--rm"]
  runtime, compiler = built["runtime"], built["compiler"]
  for binary in ("fwd", "fctl", "einheit-f", "einheit-f-ui", "f-confd",
                 "f-l7"):
    runner.run([*run, runtime, binary, "--help"])
  # The CNI plugin speaks only CNI: VERSION is its --help.
  runner.run([*run, "-e", "CNI_COMMAND=VERSION", runtime, "f-cni"])
  runner.run([*run, "--entrypoint", "f-agent", compiler, "--help"])
  runner.run([*run, "--entrypoint", "kubectl-f", compiler, "--version"])
  runner.run([*run, runtime, "einheit-f", "show", "version"])
  # With no fd behind it the probe must say "unreachable", not pass.
  try:
    runner.run([*run, runtime, "fctl", "health"])
  except StepFailed as exc:
    if "exit 2" not in str(exc):
      raise
  else:
    raise StepFailed("fctl health passed with no fd running")
  runner.run([*run, compiler, "version"])
  # A real compile, clang included: the compiler image is only worth
  # shipping if it produces objects.
  runner.run([*run, "-v", f"{REPO / 'fwl' / 'examples'}:/src:ro",
              "--entrypoint", "sh", compiler, "-c",
              "fwl compile /src/storm_shield.fw --bundle /tmp/b && "
              "ls /tmp/b/*.bpf.o"])
  return built
# Run inside a fresh Debian container with dist/ mounted at /dist:
# install the .deb the way docs/install.md says, then use what it
# installed. `f-install verify` in a container stops at bpffs and
# networkctl, so its report is printed and its exit status is not the
# verdict here.
DEB_SMOKE = """set -e
apt-get update -qq
apt-get install -y -qq --no-install-recommends /dist/{core} >/dev/null
fwl version
mkdir -p /tmp/p
printf '%s\\n' 'zone outside = [eth0]' '' '@xdp(outside)' '' \\
  'allow if conntrack(pkt).state == established' 'default drop' \\
  > /tmp/p/rules.fw
fwl check /tmp/p/rules.fw
fwl compile /tmp/p/rules.fw --bundle /tmp/b
ls /tmp/b/*.bpf.o
fwd --help >/dev/null
fctl --help >/dev/null
test ! -e /usr/bin/einheit-f
apt-get install -y -qq --no-install-recommends {all} >/dev/null
einheit-f show version
f-install verify --root / || true
"""
def step_deb_smoke(runner, opts):
  """Install the core alone on a clean Debian 13 and use it, then all
  of f.

  apt resolves the packages' Depends, so this is also the check that
  the core's short list is enough: a compile needs clang, the BPF
  headers and python3-lark from it, and none is in the base image.
  """
  debs = package_files(opts.dist)
  runner.run(["docker", "run", "--rm", "-v", f"{opts.dist}:/dist:ro",
              DEB_SMOKE_IMAGE, "sh", "-c",
              DEB_SMOKE.replace("{core}", debs[0].name).replace(
                "{all}", " ".join(f"/dist/{d.name}" for d in debs))])
def read_version():
  """The repository's VERSION."""
  return (REPO / "VERSION").read_text(encoding="utf-8").strip()

def source_pattern(pattern):
  """A CORE_SOURCES pattern as a regex: `*` within one directory, and a
  trailing `/*` the whole tree below it."""
  if pattern.endswith("/*"):
    return re.compile(re.escape(pattern[:-1]) + ".+")
  return re.compile(re.escape(pattern).replace(r"\*", "[^/]*"))

def core_source_files(tracked):
  """The paths of `tracked` (git ls-files) that are the core's source,
  sorted."""
  patterns = [source_pattern(p) for p in CORE_SOURCES]
  return sorted(path for path in tracked
                if any(p.fullmatch(path) for p in patterns)
                and not CORE_EXCLUDE.match(path))

def core_tarball_name(version=None):
  """f-firewall-core-<VERSION>.tar.gz."""
  return f"{CORE}-{version or read_version()}.tar.gz"

def write_core_tarball(out, files, version, mtime, repo=REPO):
  """A reproducible tarball of `files` under f-firewall-core-<version>/:
  sorted, owned by root, every time stamp `mtime`, gzip without a name
  or a date."""
  import gzip  # pylint: disable=import-outside-toplevel
  top = f"{CORE}-{version}"
  with open(out, "wb") as raw, \
      gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz, \
      tarfile.open(fileobj=gz, mode="w", format=tarfile.PAX_FORMAT) as tar:
    for rel in files:
      info = tar.gettarinfo(str(repo / rel), arcname=f"{top}/{rel}")
      info.uid = info.gid = 0
      info.uname = info.gname = ""
      info.mtime = mtime
      if info.isreg():
        info.mode = 0o755 if info.mode & 0o111 else 0o644
        with open(repo / rel, "rb") as handle:
          tar.addfile(info, handle)
      else:
        tar.addfile(info)
  return out

def step_dist_core(runner, opts):
  """The core's own upstream source tarball, in dist/."""
  tracked = runner.run(["git", "-C", REPO, "ls-files"],
                       capture=True).split("\n")
  files = core_source_files([t for t in tracked if t])
  missing = [f for f in files if not (REPO / f).exists()
             and not (REPO / f).is_symlink()]
  if missing:
    raise StepFailed(f"tracked but not in the tree: {missing[:5]}")
  mtime = int(runner.run(["git", "-C", REPO, "log", "-1", "--format=%ct"],
                         capture=True).strip() or 0)
  opts.dist.mkdir(parents=True, exist_ok=True)
  out = opts.dist / core_tarball_name()
  write_core_tarball(out, files, read_version(), mtime)
  print(f"{out.name}: {len(files)} files")
  return out

def debian_version(version):
  """VERSION as Debian writes an upstream version: X.Y.Z~dev."""
  return version.replace("-", "~")

def build_depends(control_text):
  """The package names of a debian/control's Build-Depends, the first
  of each set of alternatives, without versions or profiles."""
  m = re.search(r"^Build-Depends:(.*?)(?=^\S)", control_text, re.M | re.S)
  names = []
  for item in (m.group(1) if m else "").split(","):
    first = item.split("|")[0].strip()
    name = re.split(r"[\s(<\[]", first, maxsplit=1)[0]
    if name:
      names.append(name)
  return names

CORE_PACKAGING = REPO / "packaging" / "debian-core"
# The tools around a Debian build that are not the package's own
# Build-Depends: dpkg-buildpackage, the checker, and what fetches
# nothing but makes autopkgtest's commands available.
CORE_TOOLS = ("build-essential", "dpkg-dev", "fakeroot", "lintian")
CORE_IMAGE = "f-core-build"

def core_image_dockerfile(control_text):
  """The image the core is built in: Debian 13 with the Build-Depends
  installed, the only time anything is downloaded."""
  deps = " ".join(sorted(set(build_depends(control_text)) |
                         set(CORE_TOOLS)))
  return (f"FROM {DEB_SMOKE_IMAGE}\n"
          "RUN apt-get update && DEBIAN_FRONTEND=noninteractive "
          f"apt-get install -y --no-install-recommends {deps} "
          "&& rm -rf /var/lib/apt/lists/*\n")

# Run in the core's image with no network, /dist the tarball's
# directory and /packaging packaging/debian-core. The plain build first:
# configure, build and test from the tarball with fetching off, and
# nothing in _deps afterwards; then the Debian package and lintian.
CORE_OFFLINE = """set -e
cd /work
tar -xzf /dist/{tarball}
cmake -S {top} -B build -G Ninja -DF_CORE_ONLY=ON -DF_BUILD_TESTS=ON \
  -DFETCHCONTENT_FULLY_DISCONNECTED=ON
cmake --build build -j {jobs}
if [ -e build/_deps ]; then
  echo "core: something was fetched:"; ls build/_deps; exit 1
fi
ctest --test-dir build --output-on-failure --timeout 300 -j {jobs} \
  -E '{exclude}'
(cd {top}/fwl && python3 -m pytest -q -p no:cacheprovider tests/unit)
cp /dist/{tarball} {orig}
cp -r /packaging/debian {top}/debian
(cd {top} && dpkg-buildpackage -us -uc -j{jobs})
cp *.deb *.dsc *.changes *.buildinfo *.debian.tar.* /dist/debian/
set +e
lintian --pedantic --info --display-experimental --no-tag-display-limit \
  --fail-on error {changes} > /dist/debian/lintian.txt 2>&1
rc=$?
set -e
cat /dist/debian/lintian.txt
exit $rc
"""
# A container's memory is not the caller's scope's: it is capped here.
CORE_MEMORY = "12g"

def step_core(runner, opts):
  """The core from its tarball, offline: built, tested, packaged."""
  tarball = step_dist_core(runner, opts)
  control = (CORE_PACKAGING / "debian" / "control").read_text(
    encoding="utf-8")
  runner.run(["docker", "build", "-t", CORE_IMAGE, "-"],
             stdin=core_image_dockerfile(control))
  version = read_version()
  top = f"{CORE}-{version}"
  deb_upstream = debian_version(version)
  changelog = (CORE_PACKAGING / "debian" / "changelog").read_text(
    encoding="utf-8")
  deb_version = re.match(r"\S+ \(([^)]+)\)", changelog).group(1)
  (opts.dist / "debian").mkdir(parents=True, exist_ok=True)
  script = (CORE_OFFLINE
            .replace("{tarball}", tarball.name).replace("{top}", top)
            .replace("{jobs}", str(opts.jobs or os.cpu_count() or 2))
            .replace("{exclude}", opts.ctest_exclude or "^$")
            .replace("{orig}", f"{CORE}_{deb_upstream}.orig.tar.gz")
            .replace("{changes}",
                     f"{CORE}_{deb_version.split(':')[-1]}_*.changes"))
  work = opts.build_root / "build-core"
  shutil.rmtree(work, ignore_errors=True)
  work.mkdir(parents=True)
  runner.run(["docker", "run", "--rm", "--network", "none",
              "--memory", CORE_MEMORY, "--memory-swap", CORE_MEMORY,
              "--user", f"{os.getuid()}:{os.getgid()}", "-e", "HOME=/work",
              "-v", f"{opts.dist}:/dist", "-v", f"{work}:/work",
              "-v", f"{CORE_PACKAGING}:/packaging:ro",
              CORE_IMAGE, "sh", "-c", script])
  return opts.dist / "debian"

# f-l7's fuzz targets (tests/fuzz/CMakeLists.txt) and the seed corpus
# directory each one reads.
FUZZ_TARGETS = ("tls", "http", "reassembly", "packets", "ruleset", "quic",
                "table_delta")

def step_fuzz(runner, opts):
  """f-l7's parsers, reassembler and builders under libFuzzer, ASan and
  UBSan, each for --fuzz-seconds. A crash or a broken invariant makes
  the target exit nonzero, which fails the step; its input is left in
  the build directory's crash-<target>/."""
  build_dir = Path(opts.build_root) / "build-fuzz"
  jobs = ["-j", str(opts.jobs or os.cpu_count() or 2)]
  runner.run(["cmake", "-S", REPO, "-B", build_dir, "-G", "Ninja",
              "-DCMAKE_BUILD_TYPE=Debug", "-DCMAKE_CXX_COMPILER=clang++",
              "-DCMAKE_C_COMPILER=clang", "-DF_CORE_ONLY=ON",
              "-DF_BUILD_TESTS=OFF", "-DF_FUZZ=ON",
              "-DFETCHCONTENT_FULLY_DISCONNECTED=ON"])
  runner.run(["cmake", "--build", build_dir, *jobs, "--target",
              *[f"fuzz_l7_{t}" for t in FUZZ_TARGETS]])
  for target in FUZZ_TARGETS:
    work = build_dir / f"corpus-{target}"
    crash = build_dir / f"crash-{target}"
    work.mkdir(parents=True, exist_ok=True)
    crash.mkdir(parents=True, exist_ok=True)
    runner.run([build_dir / "tests" / "fuzz" / f"fuzz_l7_{target}",
                f"-max_total_time={opts.fuzz_seconds}", "-max_len=40000",
                "-rss_limit_mb=2560", f"-artifact_prefix={crash}/",
                "-print_final_stats=1", work,
                REPO / "tests" / "fuzz" / "corpus" / target])

def step_tag_check(runner, opts):
  """A release tag must be `v` + VERSION, or the release is refused.

  The .deb, the wheel and `show version` all take their number from
  VERSION. A tag that disagrees would publish artifacts whose names
  say one version and whose contents say another.
  """
  del runner
  version = read_version()
  # Between releases VERSION is X.Y.Z-dev: what master reports, never
  # what a release publishes.
  if not re.fullmatch(r"\d+\.\d+\.\d+", version):
    raise StepFailed(
      f"VERSION {version!r} is a development version; a release sets "
      f"VERSION to X.Y.Z first, then tags vX.Y.Z")
  if opts.release_tag != f"v{version}":
    raise StepFailed(
      f"tag {opts.release_tag!r} does not match VERSION {version!r}; "
      f"tag v{version}, or change VERSION first")
  print(f"tag {opts.release_tag} matches VERSION {version}")
  # The release page is made from the notes; a missing file or a link
  # that 404s there (every relative one did on v0.13.0's) is refused
  # before anything is published.
  notes = REPO / release_notes.notes_path(opts.release_tag)
  if not notes.exists():
    raise StepFailed(f"no release notes: {notes.relative_to(REPO)}")
  body = release_notes.rewrite(notes.read_text(encoding="utf-8"),
                               opts.release_tag)
  found = release_notes.problems(body, opts.release_tag, REPO)
  if found:
    raise StepFailed(f"{notes.relative_to(REPO)}: " + "; ".join(found))
  print(f"{notes.relative_to(REPO)}: every link resolves at "
        f"{opts.release_tag}")
  # CHANGELOG.md is the short list across releases: the release branch
  # moves the Unreleased entries into a dated section for this version,
  # with its compare link (docs/releasing.md).
  found = changelog.check(version, REPO)
  if found:
    raise StepFailed(f"{changelog.PATH}: " + "; ".join(found))
  print(f"{changelog.PATH}: [{version}] is dated and linked, and every "
        f"link resolves")
def helm_arch(machine=None):
  """get.helm.sh's name for this machine's architecture."""
  machine = (machine or host_platform.machine()).lower()
  arch = {"x86_64": "amd64", "amd64": "amd64", "aarch64": "arm64",
          "arm64": "arm64"}.get(machine)
  if arch is None:
    raise StepFailed(f"no pinned helm for {machine}; pass --helm")
  return arch
def fetch_helm(dest_dir, arch, opener=urllib.request.urlopen):
  """The pinned helm in `dest_dir`, downloaded and checked once.

  Raises StepFailed when the archive's digest is not the pinned one:
  a binary that is not the one reviewed is not run.
  """
  dest = Path(dest_dir) / f"helm-{HELM_VERSION}-{arch}"
  binary = dest / "helm"
  if binary.exists():
    return binary
  dest.mkdir(parents=True, exist_ok=True)
  url = HELM_URL.format(version=HELM_VERSION, arch=arch)
  print(f"+ fetch {url}", flush=True)
  with opener(url) as r:
    data = r.read()
  digest = hashlib.sha256(data).hexdigest()
  if digest != HELM_SHA256[arch]:
    raise StepFailed(f"{url}: sha256 {digest}, pinned "
                     f"{HELM_SHA256[arch]}")
  archive = dest / "helm.tar.gz"
  archive.write_bytes(data)
  with tarfile.open(archive) as tar:
    member = tar.getmember(f"linux-{arch}/helm")
    src = tar.extractfile(member)
    tmp = dest / ".helm.new"
    tmp.write_bytes(src.read())
  tmp.chmod(0o755)
  tmp.rename(binary)
  archive.unlink()
  return binary
def helm_path(opts):
  """--helm, or the pinned one under the build root."""
  if opts.helm:
    return Path(opts.helm)
  return fetch_helm(opts.build_root / "build-tools", helm_arch())
def chart_file(opts):
  """The packaged chart in dist/."""
  return opts.dist / f"f-{read_version()}.tgz"
# Keep a Changelog's headings, as Artifact Hub's kinds of change
# (artifacthub.io/docs/topics/annotations/helm/, artifacthub.io/changes).
CHANGE_KINDS = {"Added": "added", "Changed": "changed",
                "Deprecated": "deprecated", "Removed": "removed",
                "Fixed": "fixed", "Security": "security"}
_MD_LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
def artifacthub_changes(text, version):
  """CHANGELOG.md `text`'s section for `version` as Artifact Hub's
  changes, [{"kind": ..., "description": ...}]; [] without a section.

  One change per top-level bullet, under the `### Added` (etc.) heading
  it follows; a markdown link becomes its text, since Artifact Hub
  shows a change as plain text.
  """
  found = changelog.sections(text).get(version)
  if not found:
    return []
  out = []
  kind = None
  for line in found[1].split("\n"):
    m = re.match(r"^### (\w+)", line)
    if m:
      kind = CHANGE_KINDS.get(m.group(1))
    elif kind and line.startswith("- "):
      out.append({"kind": kind,
                  "description": _MD_LINK.sub(r"\1", line[2:]).strip()})
  return out
def chart_with_changes(chart, dest, changes):
  """A copy of `chart` at `dest` whose Chart.yaml also carries
  artifacthub.io/changes; returns `dest`.

  The annotation is appended as text, so the file's comments stay;
  `annotations:` must be Chart.yaml's last key and must not have it
  already.
  """
  import yaml
  shutil.rmtree(dest, ignore_errors=True)
  shutil.copytree(chart, dest)
  path = dest / "Chart.yaml"
  text = path.read_text(encoding="utf-8")
  if (not re.search(r"^annotations:\n(?:(?:  .*|#.*|)\n)*\Z", text, re.M)
      or re.search(r"^  artifacthub\.io/changes:", text, re.M)):
    raise StepFailed(f"{path}: annotations is not its last key, or has "
                     f"artifacthub.io/changes already")
  body = yaml.safe_dump(changes, sort_keys=False, allow_unicode=True,
                        width=1000)
  block = "".join(f"    {line}\n" for line in body.splitlines())
  path.write_text(text + "  artifacthub.io/changes: |\n" + block,
                  encoding="utf-8")
  return dest
def step_chart(runner, opts):
  """Lint the chart, hold it to the manifest and to kubectl f, package
  it as dist/f-<VERSION>.tgz.

  At a release (CHANGELOG.md has VERSION's section) the package is a
  copy of the chart with that section as artifacthub.io/changes,
  linted again; between releases it is the chart as it is.
  """
  helm = helm_path(opts)
  version = read_version()
  runner.run([helm, "version", "--short"])
  runner.run([helm, "lint", CHART, "--namespace", "kube-system",
              "--strict"])
  runner.run([opts.python, "-m", "pytest", "-q", "-p", "no:cacheprovider",
              "tests/test_helm_chart.py"], cwd=REPO / "deploy",
             env={"HELM": str(helm), "F_REQUIRE_HELM": "1"})
  chart = CHART
  changes = artifacthub_changes(
    (REPO / changelog.PATH).read_text(encoding="utf-8"), version)
  if changes:
    chart = chart_with_changes(CHART, opts.build_root / "chart" / "f",
                               changes)
    runner.run([helm, "lint", chart, "--namespace", "kube-system",
                "--strict"])
  opts.dist.mkdir(parents=True, exist_ok=True)
  runner.run([helm, "package", chart, "--version", version,
              "--app-version", version, "--destination", opts.dist])
  return chart_file(opts)
def step_chart_push(runner, opts):
  """Push dist/'s chart to --chart-repo (oci://...).

  Logs in first when F_REGISTRY_USER and F_REGISTRY_TOKEN are set (the
  token on helm's standard input, never on a command line).
  """
  if not opts.chart_repo.startswith("oci://"):
    raise StepFailed(f"--chart-repo {opts.chart_repo!r}: an oci:// "
                     f"repository, e.g. oci://ghcr.io/einheitdev/charts")
  chart = chart_file(opts)
  if not chart.exists():
    raise StepFailed(f"no {chart.name} in {opts.dist}; run chart first")
  helm = helm_path(opts)
  user = os.environ.get("F_REGISTRY_USER", "")
  token = os.environ.get("F_REGISTRY_TOKEN", "")
  if user and token:
    host = opts.chart_repo[len("oci://"):].split("/", 1)[0]
    runner.run([helm, "registry", "login", host, "--username", user,
                "--password-stdin"], stdin=token)
  runner.run([helm, "push", chart, opts.chart_repo])
STEPS = {"test": step_test, "package": step_package,
         "deb-smoke": step_deb_smoke, "image": step_image,
         "dist-core": step_dist_core, "core": step_core,
         "tag-check": step_tag_check, "chart": step_chart,
         "chart-push": step_chart_push, "fuzz": step_fuzz}
# What `all` runs. tag-check is only meaningful with --release-tag.
ALL_STEPS = ("test", "package", "deb-smoke", "core", "image")
def build_parser():
  """Command-line interface."""
  parser = argparse.ArgumentParser(
    prog="ci/build.py", description=__doc__.split("\n")[0])
  parser.add_argument("steps", nargs="+",
                      choices=[*STEPS, "all"])
  parser.add_argument("--build-root", default=str(REPO),
                      help="Where build-ci/ and build-release/ go")
  parser.add_argument("--dist", default=str(REPO / "dist"),
                      help="Where artifacts are written")
  parser.add_argument("--cli-repo", default="",
                      help="Fetch the cli pin from here")
  parser.add_argument("--ui-repo", default="",
                      help="Fetch the ui pin from here")
  parser.add_argument("--cli-dir", default="",
                      help="Build against this cli tree, not the pin")
  parser.add_argument("--ui-dir", default="",
                      help="Build against this ui tree, not the pin")
  parser.add_argument("-j", "--jobs", type=int, default=0)
  parser.add_argument("--fuzz-seconds", type=int, default=120,
                      help="How long each fuzz target runs (fuzz)")
  parser.add_argument("--ctest-exclude", default=DEFAULT_CTEST_EXCLUDE,
                      help="CTest -E regex ('' runs everything)")
  parser.add_argument("--python", default=sys.executable,
                      help="Interpreter with fwl's dev dependencies")
  parser.add_argument("--image", default="f",
                      help="Image name; the compiler is <name>-compiler")
  parser.add_argument("--tag", default="dev")
  parser.add_argument("--platform", default="",
                      help="e.g. linux/amd64,linux/arm64 (needs --push)")
  parser.add_argument("--push", action="store_true")
  parser.add_argument("--single-repo", action="append", default=[],
                      help="Also tag both images into this one "
                      "repository, the compiler as <tag>-compiler")
  parser.add_argument("--release-tag", default="",
                      help="For tag-check: the tag being released")
  parser.add_argument("--helm", default="",
                      help="helm to use (default: the pinned "
                      f"{HELM_VERSION}, fetched into the build root)")
  parser.add_argument("--chart-repo", default="",
                      help="For chart-push: oci://<registry>/<path>")
  return parser
def main(argv=None, runner=None):
  """Run the requested steps in order. Returns an exit code."""
  args = build_parser().parse_args(argv)
  steps = list(ALL_STEPS) if "all" in args.steps else args.steps
  opts = Options(
    build_root=Path(args.build_root).resolve(),
    dist=Path(args.dist).resolve(),
    cli_repo=args.cli_repo, ui_repo=args.ui_repo,
    cli_dir=args.cli_dir, ui_dir=args.ui_dir, jobs=args.jobs,
    fuzz_seconds=args.fuzz_seconds,
    ctest_exclude=args.ctest_exclude, python=args.python,
    image=args.image, tag=args.tag, platform=args.platform,
    push=args.push, release_tag=args.release_tag,
    single_repo=tuple(args.single_repo), helm=args.helm,
    chart_repo=args.chart_repo)
  if "," in opts.platform and not opts.push:
    print("ci/build.py: a multi-platform image can only be pushed; "
          "pass --push or one platform", file=sys.stderr)
    return 2
  runner = runner or Runner()
  for name in steps:
    print(f"=== {name}", flush=True)
    try:
      STEPS[name](runner, opts)
    except StepFailed as exc:
      print(f"=== {name}: FAILED: {exc}", file=sys.stderr)
      return 1
    print(f"=== {name}: ok", flush=True)
  return 0
if __name__ == "__main__":
  sys.exit(main())
