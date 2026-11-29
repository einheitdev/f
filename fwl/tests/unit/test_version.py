"""The compiler is released under the same number as the daemon.

`fwl` said 0.1.0 for its whole life, whatever `fd` was released as,
because the number was a literal in `__init__.py` and another in
`pyproject.toml`. Both now read the repository's VERSION file, which is
also what CMake's `project(VERSION ...)` reads.
"""
import re
from pathlib import Path

import fwl

FWL_ROOT = Path(__file__).resolve().parents[2]
REPO_ROOT = FWL_ROOT.parent


def test_the_package_version_is_the_repository_version():
  """One number, read from one file."""
  expected = (REPO_ROOT / "VERSION").read_text().strip()
  assert fwl.__version__ == expected


def test_the_version_looks_like_one():
  """Not "unknown": the in-tree package can always find its VERSION."""
  assert re.fullmatch(r"\d+\.\d+\.\d+(?:[-+.][0-9A-Za-z.]+)?",
                      fwl.__version__), fwl.__version__


def test_cmake_reads_the_same_file():
  """The other half of the claim: CMake takes its version from VERSION.

  Checked textually, because the alternative is running CMake from a
  Python unit test. If this fails, someone has put a literal version
  back into `project()`.
  """
  text = (REPO_ROOT / "CMakeLists.txt").read_text()
  assert re.search(r'file\(STRINGS "\$\{CMAKE_CURRENT_SOURCE_DIR\}/VERSION"',
                   text)
  assert "VERSION ${F_VERSION_FILE}" in text
