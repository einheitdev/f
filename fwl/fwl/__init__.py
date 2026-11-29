"""FWL — Firewall Language compiler for eBPF/XDP."""
import importlib.resources


def _read_version() -> str:
  """The release version, from the VERSION file shipped in the package.

  `fwl/fwl/VERSION` is a link to the repository's VERSION, which is
  also what CMake's `project(VERSION ...)` reads. The compiler and the
  daemon therefore carry one number between them. It was a literal
  "0.1.0" here for the compiler's whole life, whatever the daemon was
  released as.

  Returns:
    The version string, or "unknown" when the file is missing (a copy
    of the package made without its data files).
  """
  try:
    text = importlib.resources.files("fwl").joinpath("VERSION").read_text()
  except (FileNotFoundError, OSError):
    return "unknown"
  return text.strip() or "unknown"


__version__ = _read_version()
