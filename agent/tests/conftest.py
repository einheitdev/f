"""The agent's tests import f_agent from this tree and fwl beside it."""

import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT.parent / "fwl"))

import pytest  # noqa: E402

class NoSysctl:
  """Sysctls with no keys, written nowhere: an Agent or pre-stop a test
  makes without its own never reads or writes the test box's."""

  def get(self, _key):
    """No such key."""
    return None

  def set(self, key, _value):
    """Refused, as on a read-only /proc/sys."""
    raise OSError(f"no sysctls in tests: {key}")

@pytest.fixture(autouse=True)
def _no_host_sysctl(monkeypatch):
  from f_agent import node  # noqa: PLC0415 - after the path is set
  monkeypatch.setattr(node, "host_sysctl", NoSysctl)
