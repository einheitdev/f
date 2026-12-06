"""Bounds for a test that drives a browser: memory, time, and buffers.

A browser test reads from a socket in loops, keeps what a page reported,
and starts processes that can each take gigabytes. One mistake in it (an
endless recursion, a read loop that never ends, a page that floods its
console) must end the test, not the machine it runs on. An uncapped run
of console_e2e.py with such a mistake once grew to 46 GB three times and
took a workstation down.

So the cap is part of the test itself and cannot be forgotten:

- `run_capped()` re-executes the script inside a systemd scope with a
  hard memory limit (`MemoryMax`, no swap) that covers the script AND
  every browser it starts. Where there is no user systemd it sets an
  address-space limit on the script instead and says so.
- `Deadline` ends a wait or a read loop that has gone on too long.
- `keep()` appends to a list that may not grow past a size.
- `arm_timeout()` ends the whole run after a number of seconds.
"""
import os
import resource
import shutil
import signal
import subprocess
import sys
import time

# Set in the environment of a run that is already inside its cap.
CAPPED = "EINHEIT_E2E_CAPPED"
# The whole run: the script and the browsers it starts.
DEFAULT_MEMORY = 6 * 1024 ** 3
# The script alone, where the scope is not available.
DEFAULT_SCRIPT_MEMORY = 3 * 1024 ** 3
# A full run in two browsers at every window size takes about twenty
# minutes; one that has not finished in fifty is not going to.
DEFAULT_SECONDS = 50 * 60


class BoundExceeded(RuntimeError):
  """A wait, a read loop or a buffer went past its bound."""


class Deadline:
  """A point in time after which a loop must stop.

  `check()` raises once it has passed, so a loop that calls it on every
  turn cannot run for ever whatever its condition does.
  """

  def __init__(self, seconds, what, clock=time.monotonic):
    self._clock = clock
    self._end = clock() + seconds
    self._seconds = seconds
    self.what = what

  def left(self):
    """Seconds until the deadline, never below zero."""
    return max(0.0, self._end - self._clock())

  def passed(self):
    """True once the deadline is behind us."""
    return self._clock() >= self._end

  def check(self):
    """Raise BoundExceeded if the deadline has passed."""
    if self.passed():
      raise BoundExceeded(
          f"gave up after {self._seconds:g} s waiting for {self.what}")


def keep(items, item, limit=500, what="things a page reported"):
  """Append `item` to `items`, which may hold at most `limit`.

  One past the limit is not kept quietly: a page that reports without
  end is a failure of the page or of the test, and the run stops there.
  """
  if len(items) >= limit:
    raise BoundExceeded(
        f"more than {limit} {what}; the last kept was: {items[-1]!r}")
  items.append(item)


def bounded_text(text, limit=2000):
  """`text` cut to `limit` characters, saying how much was left out."""
  text = str(text)
  if len(text) <= limit:
    return text
  return f"{text[:limit]}... ({len(text) - limit} more characters)"


def limit_address_space(max_bytes):
  """Cap this process's address space; no core file of a capped death."""
  _, hard = resource.getrlimit(resource.RLIMIT_AS)
  soft = max_bytes if hard == resource.RLIM_INFINITY else min(max_bytes,
                                                              hard)
  resource.setrlimit(resource.RLIMIT_AS, (soft, hard))
  resource.setrlimit(resource.RLIMIT_CORE, (0, 0))


def lift_address_space():
  """For a child that cannot run under an address-space cap (a browser
  reserves far more than it uses): back to the hard limit. Only for use
  as a `preexec_fn`, and only where no memory scope holds the child.
  """
  _, hard = resource.getrlimit(resource.RLIMIT_AS)
  resource.setrlimit(resource.RLIMIT_AS, (hard, hard))


def scope_command(argv, max_bytes, seconds):
  """The command that runs `argv` in a memory-capped systemd scope with
  a timeout, or None where that cannot be had.
  """
  systemd_run = shutil.which("systemd-run")
  timeout = shutil.which("timeout")
  if not systemd_run or not timeout:
    return None
  probe = subprocess.run(
      [systemd_run, "--user", "--scope", "-q", "-p", "MemoryMax=64M",
       "true"], capture_output=True, check=False, timeout=20)
  if probe.returncode != 0:
    return None
  return [systemd_run, "--user", "--scope", "-q",
          "-p", f"MemoryMax={max_bytes}", "-p", "MemorySwapMax=0",
          timeout, "--signal=TERM", "--kill-after=20", str(seconds)] + argv


def arm_timeout(seconds):
  """End this process after `seconds`, whatever it is doing."""
  def give_up(signum, frame):
    del signum, frame
    sys.stderr.write(f"\ngave up: the run took more than {seconds} s\n")
    os._exit(124)
  signal.signal(signal.SIGALRM, give_up)
  signal.alarm(int(seconds))


def run_capped(max_bytes=DEFAULT_MEMORY, seconds=DEFAULT_SECONDS):
  """Make sure this run is under a memory cap and a timeout.

  Called first thing by a test's `main`. Returns only inside the cap:
  either it re-executes the script in a capped scope and exits with
  that run's status, or (already inside, or no scope to be had) it
  limits this process and returns. Returns True when browsers started
  from here are held by the scope, False when they are not and must
  lift the script's own address-space limit.
  """
  resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
  if os.environ.get(CAPPED) == "scope":
    arm_timeout(seconds)
    return True
  command = scope_command([sys.executable] + sys.argv, max_bytes, seconds)
  if command is not None:
    env = dict(os.environ)
    env[CAPPED] = "scope"
    done = subprocess.run(command, env=env, check=False)
    if done.returncode in (137, -9):
      sys.stderr.write(
          f"killed at the memory cap of {max_bytes // 1024 ** 2} MiB (or "
          "by the timeout): treat it as a runaway and find the cause "
          "before running it again\n")
    sys.exit(done.returncode)
  sys.stderr.write("no systemd user scope here: capping this script's "
                   "address space only; the browsers are not capped\n")
  limit_address_space(min(max_bytes, DEFAULT_SCRIPT_MEMORY))
  arm_timeout(seconds)
  return False
