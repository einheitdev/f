"""ingress_bench.py's pure parts: what it reads from fortio and the
command lines it runs."""

import argparse
import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import ingress_bench as ib  # noqa: E402

RESULT = {
  "ActualQPS": 4999.5,
  "DurationHistogram": {"Avg": 0.000205, "Percentiles": [
    {"Percentile": 50, "Value": 0.00019},
    {"Percentile": 99, "Value": 0.00045},
    {"Percentile": 99.9, "Value": 0.0012}]},
  "RetCodes": {"200": 74990, "-1": 10},
}

def _args(**kw):
  return argparse.Namespace(docker="docker", connections=8,
                            host="blue.example.test",
                            address="172.18.255.200", **kw)

def test_a_fortio_result_is_read_in_microseconds():
  got = ib.parse_fortio("warning line\n" + json.dumps(RESULT))
  assert got["qps"] == 4999.5
  assert round(got["mean_us"]) == 205
  assert round(got["p50_us"]) == 190 and round(got["p99_us"]) == 450
  assert got["codes"] == {"200": 74990, "-1": 10}
  assert ib.answered(got) == 74990
  assert ib.answered({"codes": {"-1": 3}}) == 0

def test_a_result_without_percentiles_has_none():
  doc = dict(RESULT, DurationHistogram={"Avg": 0.001})
  got = ib.parse_fortio(json.dumps(doc))
  assert got["p50_us"] is None and got["p99_us"] is None

def test_summary_is_median_and_range():
  runs = [{"qps": q} for q in (5.0, 1.0, 3.0)]
  assert ib.summary(runs, "qps") == (3.0, 1.0, 5.0)

def test_the_measured_client_keeps_its_connections():
  argv = ib.fortio_argv(_args(), 5000, 15)
  assert argv[:5] == ["docker", "run", "--rm", "--network", "kind"]
  assert ib.FORTIO in argv and "-keepalive=false" not in argv
  assert argv[argv.index("-qps") + 1] == "5000"
  assert argv[argv.index("-t") + 1] == "15s"
  assert argv[argv.index("-H") + 1] == "Host: blue.example.test"
  assert argv[-1] == "http://172.18.255.200/hostname"

def test_the_hammering_one_opens_a_connection_a_request():
  argv = ib.fortio_argv(_args(), 0, 21, keepalive=False, name="h")
  assert argv[argv.index("--name") + 1] == "h"
  assert "-keepalive=false" in argv
  assert argv[argv.index("-qps") + 1] == "0"

def test_the_default_policy_is_the_example():
  assert ib.POLICY.name == "ingress-guard.yaml" and ib.POLICY.exists()
