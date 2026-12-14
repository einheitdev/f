"""f's packages, as CMake installs and CPack describes them.

Each install component is one package (cmake/package_names.cmake).
These tests install every component of a configured build into a
scratch tree of its own and read the build's CPackConfig.cmake, so what
they hold is what `cpack` packs: every file in exactly one package, the
core with nothing but the firewall, the core's Depends short, the
metapackage depending on all, and every package that took files over
from f-firewall saying so. F_BUILD_DIR names the build (a `ci` or
`release` preset); without one they are skipped.
"""

import os
import pathlib
import re
import shutil
import subprocess

import pytest

REPO = pathlib.Path(__file__).resolve().parents[2]
BUILD = os.environ.get("F_BUILD_DIR", "")
COMPONENTS = ("core", "cli", "console", "appliance", "kubernetes", "meta")
SPLIT_VERSION = "0.17.0~dev-2"

needs_build = pytest.mark.skipif(
    not BUILD or not (pathlib.Path(BUILD) / "CPackConfig.cmake").exists(),
    reason="F_BUILD_DIR is not a configured build")


def _cpack_config():
  """CPackConfig.cmake's set() lines, as a dict."""
  text = (pathlib.Path(BUILD) / "CPackConfig.cmake").read_text()
  return {m.group(1): m.group(2) for m in
          re.finditer(r'^set\((\w+) "(.*)"\)$', text, re.M)}


def _field(component, field):
  """One control field of one component's package."""
  return _cpack_config().get(
      f"CPACK_DEBIAN_{component.upper()}_PACKAGE_{field}", "")


def _names(relations):
  """The package names a relation field names."""
  return {re.split(r"[\s(]", part.strip().split("|")[0].strip())[0]
          for part in relations.split(",") if part.strip()}


@pytest.fixture(name="installed", scope="module")
def fixture_installed(tmp_path_factory):
  """{component: set of paths} for every component, each installed
  into a tree of its own as cpack does (prefix /usr, DESTDIR)."""
  out = {}
  for component in COMPONENTS:
    root = tmp_path_factory.mktemp(component)
    subprocess.run(["cmake", "--install", BUILD, "--prefix", "/usr",
                    "--component", component],
                   env=dict(os.environ, DESTDIR=str(root)), check=True,
                   capture_output=True)
    paths = set()
    for dirpath, dirnames, filenames in os.walk(root):
      for name in filenames + [d for d in dirnames
                               if os.path.islink(os.path.join(dirpath, d))]:
        paths.add("/" + os.path.relpath(os.path.join(dirpath, name), root))
    out[component] = paths
    shutil.rmtree(root)
  return out


@needs_build
def test_every_file_is_in_exactly_one_package(installed):
  seen = {}
  for component, paths in installed.items():
    for path in paths:
      seen.setdefault(path, []).append(component)
  doubled = {p: c for p, c in seen.items() if len(c) > 1}
  assert not doubled


def test_every_install_rule_names_a_package():
  """An install() of f's own without a COMPONENT lands in CMake's
  Unspecified, which is in no package: the file would be built and
  never shipped. The old single component, f, is gone."""
  text = (REPO / "CMakeLists.txt").read_text()
  rules = re.findall(r"^\s*install\((.*?)\)\s*$", text, re.M | re.S)
  assert rules
  for rule in rules:
    m = re.search(r"COMPONENT\s+(\$\{_component\}|\w+)", rule)
    assert m, f"install({rule[:60]}...) names no component"
    assert m.group(1) in (*COMPONENTS, "${_component}"), rule[:60]


@needs_build
def test_the_core_is_the_firewall_and_nothing_else(installed):
  core = installed["core"]
  bins = {p for p in core if p.startswith("/usr/bin/")}
  # f-l7, the Layer 7 daemon, is core: fwd cannot use a policy with
  # rules by name without it (owner, 2026-12-12).
  assert bins == {"/usr/bin/fwd", "/usr/bin/fctl", "/usr/bin/fwl",
                  "/usr/bin/f-l7", "/usr/bin/f-fd-retry",
                  "/usr/bin/f-datapath-tune"}
  units = {p for p in core if p.startswith("/usr/lib/systemd/")}
  assert units == {f"/usr/lib/systemd/system/{u}" for u in
                   ("fd.service", "f-l7.service", "f-fd-retry.service",
                    "f-datapath-tune.service")}
  allowed = ("/usr/bin/", "/usr/lib/f/python/fwl/", "/usr/lib/systemd/",
             "/usr/lib/sysusers.d/", "/usr/share/f/fd.yaml",
             "/usr/share/f/datapath.yaml", "/usr/share/f/tables/",
             "/usr/share/man/man1/",
             "/usr/share/man/man8/", "/usr/share/doc/f-firewall-core/")
  assert {p for p in core if not p.startswith(allowed)} == set()
  # The name lists a policy may feed an fqdn table from.
  assert {"/usr/share/f/tables/ech_public_names.txt",
          "/usr/share/f/tables/doh_resolver_names.txt"} <= core
  # A manual page for every program (lintian: no-manual-page).
  for program in bins:
    name = program[len("/usr/bin/"):]
    assert {f"/usr/share/man/man1/{name}.1.gz",
            f"/usr/share/man/man8/{name}.8.gz"} & core, name
  assert {"/usr/share/doc/f-firewall-core/copyright",
          "/usr/share/doc/f-firewall-core/changelog.gz",
          "/usr/share/doc/f-firewall-core/changelog.Debian.gz"} <= core


@pytest.mark.parametrize("component,programs", [
    ("cli", {"einheit-f", "f-confd", "f-sysconf", "f-ssh-sync", "f-events",
             "f-metrics", "f-probe"}),
    ("console", {"einheit-f-ui", "f-terminal"}),
    ("appliance", {"f-update", "f-install", "f-backup", "f-history"}),
    ("kubernetes", {"f-cni", "kubectl-f", "f-agent"}),
    ("meta", set()),
])
@needs_build
def test_each_package_has_its_programs(installed, component, programs):
  got = {p[len("/usr/bin/"):] for p in installed[component]
         if p.startswith("/usr/bin/")}
  assert got == programs


@needs_build
def test_the_metapackage_is_documentation(installed):
  assert installed["meta"] == {"/usr/share/doc/f-firewall/copyright",
                               "/usr/share/doc/f-firewall/changelog"}


@needs_build
def test_the_cores_depends_are_what_fwd_fctl_and_fwl_need():
  assert _names(_field("core", "DEPENDS")) == {
      "python3", "python3-lark", "python3-click", "python3-yaml", "clang",
      "libbpf-dev"}


@needs_build
def test_the_metapackage_depends_on_every_package():
  assert _names(_field("meta", "DEPENDS")) == {
      "f-firewall-core", "f-cli", "f-console", "f-appliance",
      "f-kubernetes"}


@pytest.mark.parametrize("component", COMPONENTS[:-1])
@needs_build
def test_every_package_takes_its_files_over_from_f_firewall(component):
  """dpkg lets a package overwrite another's file only when it Replaces
  it, and apt upgrades both together only when it Breaks it. Every
  file of these packages was in f-firewall before the split."""
  expected = f"f-firewall (<< {SPLIT_VERSION})"
  assert _field(component, "REPLACES") == expected
  assert _field(component, "BREAKS") == expected


@needs_build
def test_the_metapackage_replaces_nothing():
  assert _field("meta", "REPLACES") == "" and _field("meta", "BREAKS") == ""


@needs_build
def test_the_split_version_is_the_one_cmake_names():
  text = (REPO / "cmake" / "package_names.cmake").read_text()
  assert f'set(F_SPLIT_VERSION "{SPLIT_VERSION}")' in text


@needs_build
def test_a_unit_runs_programs_of_its_package_or_what_it_depends_on(
    installed, tmp_path):
  """A unit whose program is in a package it does not depend on fails
  on a box that has the one and not the other."""
  package = dict(zip(COMPONENTS, ("f-firewall-core", "f-cli", "f-console",
                                  "f-appliance", "f-kubernetes",
                                  "f-firewall")))
  by_name = {v: k for k, v in package.items()}

  def closure(component):
    seen, todo = set(), [component]
    while todo:
      c = todo.pop()
      if c in seen:
        continue
      seen.add(c)
      todo += [by_name[n] for n in _names(_field(c, "DEPENDS"))
               if n in by_name]
    return seen
  for component, paths in installed.items():
    reach = set().union(*(installed[c] for c in closure(component)))
    for unit in (p for p in paths if p.startswith("/usr/lib/systemd/system/")
                 and p.endswith(".service")):
      text = (REPO / "deploy" / "systemd" /
              pathlib.Path(unit).name).read_text()
      for program in re.findall(r"^Exec\w*=[-@:+!]*(/usr/bin/[\w-]+)", text,
                                re.M):
        assert program in reach, f"{unit} runs {program}"


@pytest.mark.parametrize("version,accepted", [
    ("0.17.0~dev-2", True),
    ("0.17.0~dev-1", True),
    ("0.17.0~dev+ds-1", True),
    ("0.17.0~dev-1+b1", True),
    ("0.16.9-1", False),
    ("0.17.0-1", False),
    ("0.17.0~rc1-1", False),
])
def test_the_core_relation_takes_any_build_of_one_upstream_version(
    version, accepted):
  """f-cli 0.17.0~dev-2 takes a core of upstream 0.17.0~dev whoever
  built it: einheit (-2) or Debian (-1, a +ds repack, a binNMU)."""
  if not shutil.which("dpkg"):
    pytest.skip("no dpkg")
  text = (REPO / "cmake" / "package_names.cmake").read_text()
  assert "(>= ${F_DEB_UPSTREAM})" in text
  assert "(<< ${F_DEB_UPSTREAM}.~)" in text
  upstream = "0.17.0~dev"

  def holds(op, bound):
    return subprocess.run(["dpkg", "--compare-versions", version, op, bound],
                          check=False).returncode == 0
  got = holds("ge", upstream) and holds("lt", upstream + ".~")
  assert got is accepted
