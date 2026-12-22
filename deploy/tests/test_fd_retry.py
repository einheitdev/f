"""f-fd-retry: the backoff, and what it runs."""

import importlib.util
import pathlib

SPEC = importlib.util.spec_from_file_location(
    "f_fd_retry",
    pathlib.Path(__file__).resolve().parents[1] / "f_fd_retry.py")
retry = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(retry)


def test_the_backoff_doubles_up_to_a_minute():
  assert [retry.delay(n) for n in range(5)] == [10, 20, 40, 60, 60]


def test_a_calm_spell_starts_the_backoff_again():
  assert retry.next_attempt({}, 1000) == 0
  assert retry.next_attempt({"attempt": 2, "at": 1000}, 1100) == 3
  assert retry.next_attempt({"attempt": 2, "at": 1000}, 1000 + 700) == 0


class Ran:
  """A stand-in for subprocess.run that records what it was asked."""

  def __init__(self):
    self.argv = []

  def __call__(self, argv, check=False):
    del check
    self.argv.append(argv)
    return type("R", (), {"returncode": 0})()


def test_it_clears_the_failure_and_starts_fd_without_waiting(tmp_path):
  ran, slept = Ran(), []
  state = tmp_path / "fd-retry.json"
  assert retry.main(run=ran, sleep=slept.append, now=lambda: 5000.0,
                    path=state) == 0
  assert slept == [10]
  assert ran.argv == [["systemctl", "reset-failed", "fd.service"],
                      ["systemctl", "start", "--no-block", "fd.service"]]
  retry.main(run=ran, sleep=slept.append, now=lambda: 5030.0, path=state)
  assert slept == [10, 20]


def test_fd_service_hands_its_failure_to_the_retry():
  unit = (pathlib.Path(__file__).resolve().parents[1] / "systemd" /
          "fd.service").read_text()
  assert "OnFailure=f-fd-retry.service" in unit

def test_fd_service_reclaims_a_leftover_before_fd_starts():
  unit = (pathlib.Path(__file__).resolve().parents[1] / "systemd" /
          "fd.service").read_text()
  # With full privileges ('+'), and never holding up the start ('-').
  pre = [line for line in unit.splitlines()
         if line.startswith("ExecStartPre=")]
  assert pre == [
    "ExecStartPre=-+/usr/bin/fwd -c /etc/f/fd.yaml reclaim-xdp",
    # The upgrade's rewrite of what 0.17.0's firstboot wrote, as the
    # unit's own user, never holding up the start either.
    "ExecStartPre=-/usr/bin/fwl upgrade-policy --config /etc/f/fd.yaml"]
  assert unit.index("ExecStartPre=") < unit.index("ExecStart=/usr/bin/fwd")


def test_fd_service_starts_f_l7_beside_it():
  """`set l7 on` reaches fwd, which can start no unit: with nothing
  else starting f-l7, the first rule by name reset every connection it
  held."""
  unit = (pathlib.Path(__file__).resolve().parents[1] / "systemd" /
          "fd.service").read_text()
  head = unit.split("[Service]")[0].splitlines()
  assert "Wants=f-l7.service" in head
  l7 = (pathlib.Path(__file__).resolve().parents[1] / "systemd" /
        "f-l7.service").read_text().splitlines()
  # Ordered after fd, so that fd's start waits on nothing of f-l7's.
  assert "After=fd.service" in l7
