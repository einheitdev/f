"""kind_encap.py's capture of pod packets outside the tunnel."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_encap  # noqa: E402

def test_the_clear_capture_is_pod_to_pod_only():
  # A worker pod's packets to the control-plane node's API server leave
  # natively by design; only pod-to-pod packets must not.
  f = kind_encap.clear_filter("10.244.0.0/16")
  assert f == "src net 10.244.0.0/16 and dst net 10.244.0.0/16"
  assert kind_encap.POD_NET == "10.244.0.0/16"
