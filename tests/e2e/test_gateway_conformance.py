"""gateway_conformance.py's own parts: the base manifests' Gateways left
out of the readiness checks, and the results read from the log."""

import pathlib
import sys

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import gateway_conformance as gc  # noqa: E402

BASE = """apiVersion: v1
kind: Namespace
metadata:
  name: gateway-conformance-infra
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: same-namespace
  namespace: gateway-conformance-infra
spec:
  gatewayClassName: "{GATEWAY_CLASS_NAME}"
  listeners: [{name: http, port: 80, protocol: HTTP}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata:
  name: all-namespaces
  namespace: gateway-conformance-infra
  annotations: {keep: "1"}
spec:
  gatewayClassName: "{GATEWAY_CLASS_NAME}"
  listeners: [{name: http, port: 80, protocol: HTTP}]
"""

def test_only_the_gateways_are_annotated_and_the_rest_kept():
  text, n = gc.skip_base_gateways(BASE)
  docs = list(yaml.safe_load_all(text))
  assert n == 2 and len(docs) == 3
  assert "annotations" not in docs[0]["metadata"]
  for d in docs[1:]:
    assert d["metadata"]["annotations"][gc.SKIP_READINESS] == "true"
  assert docs[2]["metadata"]["annotations"]["keep"] == "1"
  # The class placeholder the suite fills in is left as it was.
  assert docs[1]["spec"]["gatewayClassName"] == "{GATEWAY_CLASS_NAME}"

def test_results_are_the_top_level_tests():
  log = ("=== RUN   TestConformance\n"
         "    --- PASS: TestConformance/TLSRouteSimpleSameNamespace (3.1s)\n"
         "        --- PASS: TestConformance/TLSRouteSimpleSameNamespace/x"
         " (1.0s)\n"
         "    --- FAIL: TestConformance/TLSRouteInvalidNoMatchingListener"
         " (300.0s)\n")
  assert gc.results(log) == {
    "TLSRouteSimpleSameNamespace": "PASS",
    "TLSRouteInvalidNoMatchingListener": "FAIL"}
