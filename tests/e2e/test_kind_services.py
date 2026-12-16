"""kind_services.py's check 10: a held connection to a backend that
leaves its Service."""

import pathlib
import subprocess
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_services  # noqa: E402

def test_the_unready_pod_is_published_and_never_ready():
  docs = kind_services.unready_workload("worker")["items"]
  pod = next(d for d in docs if d["kind"] == "Pod")
  svc = next(d for d in docs if d["kind"] == "Service")
  assert pod["spec"]["nodeName"] == "worker"
  probe = pod["spec"]["containers"][0]["readinessProbe"]["exec"]["command"]
  assert probe[-1] == "exit 1"
  assert svc["spec"]["publishNotReadyAddresses"] is True
  assert svc["spec"]["selector"] == pod["metadata"]["labels"]
  assert {(p["port"], p["protocol"]) for p in svc["spec"]["ports"]} == {
    (80, "TCP"), (81, "UDP")}

def test_the_held_connection_asks_twice_on_one_connection():
  line = kind_services.held_script("10.96.0.7", hold=12)
  # One nc, so one connection, carries both requests.
  assert line.count("busybox nc") == 1 and line.endswith("10.96.0.7 80")
  assert line.count("GET /hostname HTTP/1.1") == 2
  assert "sleep 12" in line
  # No idle timeout on nc (it would close the connection while it
  # waits); the whole is bounded past the wait instead.
  assert "nc -w" not in line and "timeout 32 busybox nc" in line
  # The second closes it, so nc ends when the server answers.
  assert line.index("Connection: close") > line.index("sleep 12")

def test_answers_are_counted_by_status_and_name():
  two = ("HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nunready"
         "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\nunready")
  assert kind_services.answered(two, "unready") == 2
  assert kind_services.answered(two[:len(two) // 2], "unready") == 1
  assert kind_services.answered("", "unready") == 0
  assert kind_services.answered("HTTP/1.1 200 OK\r\n\r\nother",
                                "unready") == 0

def test_udp_asks_from_one_fixed_port(monkeypatch):
  seen = []

  def fake_run(argv, **_):
    seen.append(argv)
    return subprocess.CompletedProcess(argv, 0, stdout="unready\n")

  class FakeRun:
    kubectl = "kubectl"

    @staticmethod
    def env():
      return {}

  monkeypatch.setattr(kind_services.subprocess, "run", fake_run)
  assert kind_services.udp_ask(FakeRun, "frontend-0", "10.96.0.7") == (
    "unready")
  assert seen[0][:6] == ["kubectl", "exec", "-n", "demo", "frontend-0",
                         "--"]
  assert f"-p {kind_services.UNREADY_UDP_PORT} 10.96.0.7 81" in seen[0][-1]
