"""kind_fqdn.py's web servers: what serves in which image."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_fqdn  # noqa: E402

def test_both_ports_are_served_in_either_image():
  agn = kind_fqdn.serve_command(
    "registry.k8s.io/e2e-test-images/agnhost:2.53")
  assert "--http-port=80 " in agn and "--http-port=8080 " in agn
  py = kind_fqdn.serve_command("f-compiler:rc")
  assert "http.server 80 " in py and "http.server 8080 " in py
