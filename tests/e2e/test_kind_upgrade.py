"""kind_upgrade.py's pure parts: the manifest, the stream analysis, the
capture."""

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_upgrade as up  # noqa: E402

MANIFEST = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: f-cni-config
  namespace: kube-system
data:
  mtu: "1450"
---
      image: ghcr.io/einheitdev/f:0.12.0
      image: ghcr.io/einheitdev/f-compiler:0.12.0
"""

def test_released_images_are_ghcr_by_version():
  assert up.release_images("0.11.0") == (
    "ghcr.io/einheitdev/f:0.11.0", "ghcr.io/einheitdev/f-compiler:0.11.0")

def test_only_local_builds_are_loaded():
  assert up.local_names("docker.io/library/f:rc",
                        "ghcr.io/einheitdev/f-compiler:0.11.0") == ["f:rc"]

def test_the_pod_targets_never_share_the_services_backend_port():
  # A ClusterIP stream and a direct connection from one source port
  # must never be one 4-tuple at the backend.
  targets = up.stream_targets(["10.96.0.10", "fd00:10:96::a"],
                              ["10.244.1.5", "fd00:10:244:1::5"])
  assert targets == [
    "clusterip-v4,10.96.0.10,80", "clusterip-v6,fd00:10:96::a,80",
    f"pod-v4,10.244.1.5,{up.DIRECT_PORT}",
    f"pod-v6,fd00:10:244:1::5,{up.DIRECT_PORT}"]
  assert up.DIRECT_PORT != up.SERVICE_PORT

def test_configure_sets_images_and_settings():
  text = up.configure(MANIFEST, "docker.io/library/f:rc",
                      "docker.io/library/f-compiler:rc", "172.18.0.2",
                      routing="tunnel", encryption="wireguard")
  assert "image: docker.io/library/f:rc\n" in text
  assert "image: docker.io/library/f-compiler:rc\n" in text
  assert "ghcr.io" not in text
  assert ('data:\n  api-host: "172.18.0.2"\n  api-port: "6443"\n'
          '  nodeports: "1"\n  routing: tunnel\n  encryption: wireguard\n'
          '  mtu: "1450"\n') in text

def test_configure_without_encryption_sets_none():
  text = up.configure(MANIFEST, "a:1", "b:1", "10.0.0.1")
  assert "encryption" not in text and "routing: native" in text

def test_configure_refuses_a_manifest_without_the_configmap():
  with pytest.raises(ValueError):
    up.configure("kind: DaemonSet\n", "a:1", "b:1", "10.0.0.1")

def test_events_skip_what_is_not_json():
  text = 'pulling\n{"ev": "line", "label": "a", "t": 1}\n{broken\n'
  assert up.events(text) == [{"ev": "line", "label": "a", "t": 1}]

def lines(label, start, stop, every=0.1):
  """A stream's line events from `start` to `stop`."""
  n = round((stop - start) / every)
  return [{"ev": "line", "label": label, "t": start + i * every}
          for i in range(n + 1)]

def test_an_unbroken_stream_has_its_period_as_its_longest_gap():
  evs = lines("pod-v4", 0, 100)
  report = up.stream_report(evs, t_start=50, now=100.05)
  r = report["pod-v4"]
  assert r["longest_gap"] == pytest.approx(0.1, abs=0.01)
  assert r["drops"] == []
  ok, _ = up.streams_unbroken(report, max_gap=1.0)
  assert ok

def test_a_pause_during_the_roll_is_found_and_placed():
  evs = lines("pod-v4", 0, 60) + lines("pod-v4", 63, 100)
  report = up.stream_report(evs, t_start=55, now=100)
  r = report["pod-v4"]
  assert r["longest_gap"] == pytest.approx(3.0, abs=0.01)
  assert r["gap_at"] == pytest.approx(5.0, abs=0.01)
  ok, detail = up.streams_unbroken(report, max_gap=1.0)
  assert not ok and "pod-v4" in detail

def test_a_pause_long_before_the_roll_is_not_counted():
  evs = lines("a", 0, 10) + lines("a", 15, 100)
  report = up.stream_report(evs, t_start=80, now=100)
  assert report["a"]["longest_gap"] == pytest.approx(0.1, abs=0.01)

def test_a_stream_that_stopped_has_its_silence_to_now_as_a_gap():
  evs = lines("a", 0, 60)
  report = up.stream_report(evs, t_start=50, now=90)
  assert report["a"]["longest_gap"] == pytest.approx(30.0, abs=0.01)
  assert not up.streams_unbroken(report, max_gap=1.0)[0]

def test_a_drop_breaks_the_stream():
  evs = lines("a", 0, 100) + [{"ev": "drop", "label": "a", "t": 70,
                               "err": "closed"}]
  report = up.stream_report(evs, t_start=60, now=100)
  ok, detail = up.streams_unbroken(report, max_gap=1.0)
  assert not ok and "1 drops" in detail

def test_probes_count_from_the_roll_on():
  evs = [{"ev": "probe", "label": "a", "t": 10, "ok": False},
         {"ev": "probe", "label": "a", "t": 60, "ok": True},
         {"ev": "probe", "label": "a", "t": 61, "ok": True}]
  report = up.stream_report(evs, t_start=50, now=70)
  assert report["a"]["probes"] == 2
  assert up.probes_answered(report)[0]
  evs.append({"ev": "probe", "label": "a", "t": 62, "ok": False})
  report = up.stream_report(evs, t_start=50, now=70)
  assert not up.probes_answered(report)[0]

def test_the_denied_pod_must_be_refused_every_time():
  refused = [{"ev": "probe", "label": "a", "t": 1, "ok": False}] * 3
  assert up.denied_refused(refused)[0]
  assert not up.denied_refused(refused + [
    {"ev": "probe", "label": "a", "t": 2, "ok": True}])[0]
  assert not up.denied_refused([])[0]

CAPTURE = """\
12:00:00.000001 IP 172.18.0.3.51871 > 172.18.0.2.51871: UDP, length 128
\tE..........
12:00:00.000002 IP 172.18.0.3.51871 > 172.18.0.2.51871: UDP, length 96
12:00:00.000003 IP 172.18.0.3.43210 > 172.18.0.2.6443: Flags [P.], length 9
\t....UPGREPLY-00000001-xxxx
"""

def test_the_capture_counts_wireguard_and_clear_payload():
  got = up.parse_capture(CAPTURE)
  assert got["packets"] == 3
  assert got["wireguard"] == 2
  assert got["clear_payload_lines"] == 1
  assert got["other_top"] == [("172.18.0.3.43210 > 172.18.0.2.6443", 1)]

def test_results_need_every_check_to_have_run_and_passed(capsys):
  assert up.report_results({"a": (True, ""), "b": (True, "")}, 2) == 0
  assert up.report_results({"a": (True, ""), "b": (False, "")}, 2) == 1
  assert up.report_results({"a": (True, "")}, 2) == 1
  out = capsys.readouterr().out
  assert "FAIL  b" in out and "1 of 2 checks ran" in out
