#!/usr/bin/env python3
"""The Gateway API's own conformance tests for TLSRoute, against f.

Runs `sigs.k8s.io/gateway-api/conformance` (`--version`, 1.7.0 by
default) on a cluster where f serves its GatewayClass, normally the one
`kind_gateway.py` made (`--kubeconfig`), with the features f claims
(GATEWAY_FEATURES) and only the tests named `TLSRoute*` (`--run`).

One change to the suite, said here and in the report: its base
manifests' Gateways (`same-namespace`, `all-namespaces`, ...) have HTTP
and HTTPS listeners only, which f does not serve, so they are never
Programmed, and the suite's setup waits for every Gateway of its
namespaces to be. They carry the suite's own annotation for a Gateway
its readiness checks skip (`gateway-api/skip-this-for-readiness`); the
TLSRoute tests do not use them. A test that makes a Gateway with HTTP
listeners of its own (TLSRouteInvalidNoMatchingListener) still waits
for it, and fails.

`--usable-address` and `--unusable-address` add GatewayStaticAddresses
(run it with `--run GatewayStaticAddresses`): the feature is claimed for
that run alone, and the suite's flags of the same names say which
addresses to ask (one in f's LoadBalancerPool and free, one outside
it). f does not claim the feature (GATEWAY_FEATURES): the test's Gateway
has an HTTP listener, which f does not serve, so it fails at its second
step, where the Gateway must be accepted. `--static-tls-listener` makes
that listener TLS in Passthrough mode (keeping its name) in the overlay,
to see how far f gets with the addresses: a change to the test, said in
the report, and not a result that counts.

Needs Go (a toolchain the module asks for is fetched by `go`), network
to proxy.golang.org, and the host reaching the Gateways' addresses (on
kind: the host is on kind's network). Writes its module, the patched
manifests and the log under `--work`; prints each test's result.
"""

import argparse
import json
import os
import pathlib
import re
import subprocess
import sys
import tempfile

import yaml

GATEWAY_FEATURES = ("Gateway,TLSRoute,ReferenceGrant,"
                    "GatewayRouteHostnameIntersectionPrecedence")
STATIC_FEATURE = "GatewayStaticAddresses"
STATIC_MANIFEST = "tests/gateway-static-addresses.yaml"
SKIP_READINESS = "gateway-api/skip-this-for-readiness"

GO_MOD = """module fconformance

go 1.27

require (
\tsigs.k8s.io/gateway-api {v}
\tsigs.k8s.io/gateway-api/conformance {v}
)

replace sigs.k8s.io/gateway-api => sigs.k8s.io/gateway-api {v}
"""

GO_TEST = """package fconformance

import (
\t"embed"
\t"io/fs"
\t"testing"

\t"sigs.k8s.io/gateway-api/conformance"
)

//go:embed overlay
var overlay embed.FS

// patched reads a file from over where it has it, else from base.
type patched struct {
\tbase fs.FS
\tover fs.FS
}

func (p patched) Open(name string) (fs.File, error) {
\tif f, err := p.over.Open(name); err == nil {
\t\treturn f, nil
\t}
\treturn p.base.Open(name)
}

func TestConformance(t *testing.T) {
\topts := conformance.DefaultOptions(t)
\tsub, err := fs.Sub(overlay, "overlay")
\tif err != nil {
\t\tt.Fatal(err)
\t}
\topts.ManifestFS = []fs.FS{patched{base: &conformance.Manifests, over: sub}}
\tconformance.RunConformanceWithOptions(t, opts)
}
"""

def skip_base_gateways(text):
  """The suite's base manifests with every Gateway annotated to be left
  out of its readiness checks; how many were."""
  docs = [d for d in yaml.safe_load_all(text) if d]
  n = 0
  for d in docs:
    if d.get("kind") == "Gateway":
      d.setdefault("metadata", {}).setdefault("annotations", {})[
        SKIP_READINESS] = "true"
      n += 1
  return yaml.safe_dump_all(docs, sort_keys=False), n

def static_tls_listener(text):
  """GatewayStaticAddresses' manifest with its Gateways' listeners TLS
  in Passthrough mode, names and ports kept."""
  docs = [d for d in yaml.safe_load_all(text) if d]
  for d in docs:
    if d.get("kind") == "Gateway":
      for li in d["spec"]["listeners"]:
        li["protocol"] = "TLS"
        li["tls"] = {"mode": "Passthrough"}
  return yaml.safe_dump_all(docs, sort_keys=False)

def test_args(args):
  """`go test`'s arguments after `-args`."""
  features = GATEWAY_FEATURES
  out = [f"-gateway-class={args.gateway_class}"]
  if args.usable_address or args.unusable_address:
    features += "," + STATIC_FEATURE
    out += [f"-usable-address={args.usable_address}",
            f"-unusable-address={args.unusable_address}"]
  return out + [f"-supported-features={features}"]

def results(log):
  """{test: PASS or FAIL} of the suite's top-level tests in a `go test
  -v` log."""
  out = {}
  for m in re.finditer(r"^    --- (PASS|FAIL): TestConformance/(\w+) ",
                       log, re.M):
    out[m.group(2)] = m.group(1)
  return out

def go(work, env, *argv, timeout=3600):
  r = subprocess.run(["go", *argv], cwd=work, env=env, capture_output=True,
                     text=True, timeout=timeout, check=False)
  if r.returncode != 0:
    raise RuntimeError(f"go {' '.join(argv)}: {r.stderr[-2000:]}")
  return r.stdout

def main():
  """Prepare the module, run the tests, report."""
  ap = argparse.ArgumentParser(description=__doc__)
  ap.add_argument("--kubeconfig", required=True)
  ap.add_argument("--work", default=tempfile.gettempdir())
  ap.add_argument("--version", default="v1.7.0")
  ap.add_argument("--gateway-class", default="f")
  ap.add_argument("--run", default="TLSRoute")
  ap.add_argument("--usable-address", default="",
                  help="for GatewayStaticAddresses: free, in f's pool")
  ap.add_argument("--unusable-address", default="",
                  help="for GatewayStaticAddresses: outside f's pool")
  ap.add_argument("--static-tls-listener", action="store_true",
                  help="GatewayStaticAddresses' listener made TLS "
                  "Passthrough (a change to the test, not counted)")
  args = ap.parse_args()
  work = pathlib.Path(args.work) / "gateway-conformance"
  (work / "overlay" / "base").mkdir(parents=True, exist_ok=True)
  env = dict(os.environ, GOFLAGS="-modcacherw", GOTOOLCHAIN="auto",
             KUBECONFIG=args.kubeconfig)
  (work / "go.mod").write_text(GO_MOD.format(v=args.version))
  (work / "conformance_test.go").write_text(GO_TEST)
  go(work, env, "mod", "download", "sigs.k8s.io/gateway-api/conformance@"
     + args.version)
  src = json.loads(go(work, env, "mod", "download", "-json",
                      "sigs.k8s.io/gateway-api/conformance@"
                      + args.version))["Dir"]
  text, n = skip_base_gateways(
    (pathlib.Path(src) / "base" / "manifests.yaml").read_text())
  (work / "overlay" / "base" / "manifests.yaml").write_text(text)
  print(f"{n} base Gateways left out of the readiness checks", flush=True)
  over = work / "overlay" / STATIC_MANIFEST
  if args.static_tls_listener:
    over.parent.mkdir(parents=True, exist_ok=True)
    over.write_text(static_tls_listener(
      (pathlib.Path(src) / STATIC_MANIFEST).read_text()))
    print("GatewayStaticAddresses' listener made TLS Passthrough: not "
          "the suite's test", flush=True)
  elif over.exists():
    # An earlier run's change, not this one's.
    over.unlink()
  go(work, env, "mod", "tidy")
  r = subprocess.run(
    ["go", "test", "-v", "-timeout", "60m", "-run",
     f"TestConformance/{args.run}", ".", "-args", *test_args(args)],
    cwd=work, env=env, capture_output=True, text=True, check=False)
  (work / "conformance.log").write_text(r.stdout + r.stderr)
  got = results(r.stdout)
  for name, word in sorted(got.items()):
    print(f"{word}  {name}")
  passed = sum(w == "PASS" for w in got.values())
  print(f"\n{passed}/{len(got)}; the log: {work / 'conformance.log'}")
  return 0 if got and passed == len(got) else 1

if __name__ == "__main__":
  sys.exit(main())
