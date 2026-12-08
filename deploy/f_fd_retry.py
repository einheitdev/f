#!/usr/bin/env python3
"""Start fd again after systemd gave up on it, backing off.

fd.service keeps a start limit (three starts in five minutes) because
the start job is what holds network.target, and sshd with it, at boot:
without a limit a policy that cannot load would hold the box's own
management access forever. The limit then leaves fd `failed`, which on
a running box is a firewall that stays down after its third crash.

This runs as fd.service's OnFailure= unit. It waits (10 s, then 20 s,
40 s, at most 60 s; back to 10 s once fd has stayed up for ten
minutes), clears the failure and starts fd again without waiting for
it, so fd never stays down for good and boot is never held by it
(docs/architecture.md, rule 5).
"""

import json
import pathlib
import subprocess
import sys
import time

STATE = pathlib.Path("/run/f/fd-retry.json")
FIRST_S = 10
MAX_S = 60
CALM_S = 600


def delay(attempt):
  """Seconds to wait before retry number `attempt` (0-based)."""
  return min(FIRST_S * 2 ** attempt, MAX_S)


def next_attempt(state, now):
  """The attempt number this retry is, from the last one recorded."""
  if not state or now - state.get("at", 0) > CALM_S + MAX_S:
    return 0
  return state.get("attempt", -1) + 1


def load(path):
  """The recorded state, or nothing."""
  try:
    return json.loads(path.read_text())
  except (OSError, ValueError):
    return {}


def main(run=subprocess.run, sleep=time.sleep, now=time.time, path=STATE):
  """Wait, clear fd's failure and start it; 0 always (a retry that
  could not run is said in the journal and tried at the next failure)."""
  attempt = next_attempt(load(path), now())
  wait = delay(attempt)
  print(f"fd failed and systemd stopped retrying; starting it again in "
        f"{wait} s (retry {attempt + 1})", flush=True)
  try:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"attempt": attempt, "at": now()}))
  except OSError as e:
    print(f"cannot record the retry in {path}: {e}", flush=True)
  sleep(wait)
  for argv in (["systemctl", "reset-failed", "fd.service"],
               ["systemctl", "start", "--no-block", "fd.service"]):
    r = run(argv, check=False)
    if r.returncode != 0:
      print(f"{' '.join(argv)} exited {r.returncode}", flush=True)
  return 0


if __name__ == "__main__":
  sys.exit(main())
