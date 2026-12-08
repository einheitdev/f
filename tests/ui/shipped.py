#!/usr/bin/env python3
"""The console as the package runs it, on a box with no systemd.

Every browser test used to drive a console that ran as root, and the
packaged one does not: `deploy/systemd/einheit-f-ui.service` runs it as
`www-data`, in a file system it may not write, with one capability.
So a console that changed the policy by writing `/etc/f/rules.fw`
passed every test and was read-only on every box it was installed on.

This module reads that unit file and turns it into the command that
starts the console under the same restrictions with `unshare` and
`setpriv`: the unit is the only list of them. A directive the unit
gains is either reproduced here, named here as one that cannot be
without systemd (with why that is safe to leave to the real-systemd
check), or a failed test (`deploy/tests/test_ui_as_shipped.py`).

  shipped.py show     the restrictions and the launcher, as text
"""

import pathlib
import shlex
import sys

F_TREE = pathlib.Path(__file__).resolve().parents[2]
UNIT = F_TREE / "deploy" / "systemd" / "einheit-f-ui.service"

# Directives that restrict the process, and are reproduced by
# `launcher`. The value says how.
REPRODUCED = {
    "User": "setpriv --reuid",
    "Group": "setpriv --regid",
    "SupplementaryGroups": "setpriv --groups: these and no others",
    "NoNewPrivileges": "setpriv --no-new-privs",
    "CapabilityBoundingSet": "setpriv --bounding-set: these and no others",
    "AmbientCapabilities": "setpriv --inh-caps and --ambient-caps",
    "ProtectSystem": "strict: every mount but /dev, /proc and /sys is "
                     "remounted read-only in a mount namespace of its own",
    "StateDirectory": "made under /var/lib, given to User and Group, "
                      "and the one place left writable",
    "StateDirectoryMode": "the state directory's mode",
    "ProtectHome": "/home, /root and /run/user are empty and read-only",
    "PrivateTmp": "/tmp and /var/tmp are new and empty",
    "ReadOnlyPaths": "read-only like everything else",
    "ProtectKernelTunables": "/proc/sys and /sys are read-only",
    "ProtectControlGroups": "/sys/fs/cgroup is read-only",
}

# Directives that restrict the process and that only systemd can
# apply: each is a system call filter. The console runs with an empty
# bounding set but for binding its port, as a user that owns nothing,
# so what these add is defence in depth against a console that has
# already been taken over. Whether the console WORKS under them is
# what the real-systemd check answers (deploy/image/console_vm.py).
NOT_WITHOUT_SYSTEMD = {
    "ProtectKernelModules": "no module loading: the bounding set has "
                            "no CAP_SYS_MODULE either way",
    "RestrictSUIDSGID": "a seccomp filter on chmod",
    "LockPersonality": "a seccomp filter on personality(2)",
}

# The console's fence (docs/architecture.md): cgroup limits and its place
# in the OOM order. They bound what it may use, not what it may do, and
# only a cgroup of its own holds them: the KVM chaos walk
# (deploy/image/console_vm_chaos.py) makes it eat memory against them.
RESOURCE_FENCE = {
    "MemoryMax": "a cgroup memory limit",
    "TasksMax": "a cgroup task limit",
    "CPUWeight": "a cgroup CPU weight",
    "OOMScoreAdjust": "its place in the OOM killer's order",
}

# Directives that say how the service is run, not what it may do.
NOT_A_RESTRICTION = {
    "Type", "ExecStart", "ExecCondition", "Restart", "RestartSec",
    "RestartSteps", "RestartMaxDelaySec",
    "StandardOutput", "StandardError", "SyslogIdentifier",
    "RuntimeDirectory", "RuntimeDirectoryPreserve",
}

def parse_unit(text):
  """The `[Service]` section of a unit file: directive to its values.

  A directive given twice has both values, in order; a value
  continued with a backslash is one value.
  """
  service = {}
  section = ""
  pending = ""
  for raw in text.splitlines():
    line = pending + raw.strip()
    pending = ""
    if line.endswith("\\"):
      pending = line[:-1].rstrip() + " "
      continue
    if not line or line.startswith(("#", ";")):
      continue
    if line.startswith("[") and line.endswith("]"):
      section = line[1:-1]
      continue
    if section != "Service" or "=" not in line:
      continue
    key, value = line.split("=", 1)
    service.setdefault(key.strip(), []).append(value.strip())
  return service

def unaccounted(service):
  """The unit's directives this module has no word for: a restriction
  nobody decided how to test."""
  known = (set(REPRODUCED) | set(NOT_WITHOUT_SYSTEMD) |
           set(RESOURCE_FENCE) | NOT_A_RESTRICTION)
  return sorted(set(service) - known)

def _one(service, key, default=""):
  values = service.get(key, [])
  return values[-1] if values else default

def _yes(service, key):
  return _one(service, key).lower() in ("yes", "true", "on", "1")

def _caps(service, key):
  """Capability names of a directive, as setpriv spells them."""
  names = []
  for value in service.get(key, []):
    for cap in value.split():
      names.append(cap.removeprefix("CAP_").lower())
  return names

def restrictions(service):
  """What the unit holds the console to, as plain values.

  `user`, `group`, `groups` (list), `no_new_privs`, `bounding` and
  `ambient` (capability lists), `protect_system`, `state_dirs` (paths
  under /var/lib), `state_mode`, `protect_home`, `private_tmp`.
  """
  if _one(service, "ProtectSystem") not in ("strict", ""):
    raise ValueError("only ProtectSystem=strict is reproduced here; the "
                     f"unit says {_one(service, 'ProtectSystem')}")
  return {
      "user": _one(service, "User", "root"),
      "group": _one(service, "Group", "root"),
      "groups": [g for v in service.get("SupplementaryGroups", [])
                 for g in v.split()],
      "no_new_privs": _yes(service, "NoNewPrivileges"),
      "bounding": _caps(service, "CapabilityBoundingSet"),
      "ambient": _caps(service, "AmbientCapabilities"),
      "protect_system": _one(service, "ProtectSystem"),
      "state_dirs": ["/var/lib/" + d
                     for v in service.get("StateDirectory", [])
                     for d in v.split()],
      "state_mode": _one(service, "StateDirectoryMode", "0755"),
      "protect_home": _yes(service, "ProtectHome"),
      "private_tmp": _yes(service, "PrivateTmp"),
  }

def setpriv_argv(held):
  """The `setpriv` command line for `restrictions()`'s values."""
  argv = ["setpriv", "--reuid", held["user"], "--regid", held["group"]]
  if held["groups"]:
    argv += ["--groups", ",".join(held["groups"])]
  else:
    argv += ["--clear-groups"]
  bounding = ",".join(["-all"] + ["+" + c for c in held["bounding"]])
  ambient = ",".join(["-all"] + ["+" + c for c in held["ambient"]])
  argv += ["--bounding-set", bounding, "--inh-caps", ambient,
           "--ambient-caps", ambient]
  if held["no_new_privs"]:
    argv += ["--no-new-privs"]
  return argv

def launcher(held, command, log, pidfile, extra_state=()):
  """A shell script, to run as root, that starts `command` (a list)
  held as `restrictions()` says, in the background.

  `extra_state` names more directories to make, give to the user and
  leave writable: a test's second console has a state directory of
  its own, as a second unit would.
  """
  state = list(held["state_dirs"]) + list(extra_state)
  lines = ["set -e"]
  for d in state:
    q = shlex.quote(d)
    lines += [f"mkdir -p {q}",
              f"chown -R {held['user']}:{held['group']} {q}",
              f"chmod {held['state_mode']} {q}"]
  inner = ["set -e"]
  # Writable first, as mounts of their own, so that making the rest
  # read-only leaves them be.
  for d in state:
    q = shlex.quote(d)
    inner.append(f"mount --bind {q} {q}")
  keep = list(state)
  if held["private_tmp"]:
    inner += ["mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /tmp",
              "mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /var/tmp"]
    keep += ["/tmp", "/var/tmp"]
  if held["protect_home"]:
    for d in ("/home", "/root", "/run/user"):
      inner.append(f"[ ! -d {d} ] || mount -t tmpfs -o ro,mode=000 tmpfs {d}")
  if held["protect_system"] == "strict":
    cases = "|".join(["/dev", "/dev/*", "/proc", "/proc/*"] +
                     [shlex.quote(k) for k in keep])
    # Every mount there is, deepest last, but for the API file systems
    # and what was just made writable. /sys is made read-only too
    # (ProtectKernelTunables, ProtectControlGroups).
    inner.append(
        "awk '{print $5}' /proc/self/mountinfo | while read -r mp; do "
        f"case \"$mp\" in {cases}) continue;; esac; "
        "mount -o remount,bind,ro \"$mp\" 2>/dev/null || "
        "mount -o remount,ro \"$mp\" || exit 1; done")
  run = " ".join(shlex.quote(a) for a in setpriv_argv(held) + list(command))
  inner.append(f"exec {run}")
  script = "\n".join(inner)
  lines.append(
      "setsid nohup unshare --mount --propagation private sh -c "
      f"{shlex.quote(script)} > {shlex.quote(log)} 2>&1 &")
  lines.append(f"echo $! > {shlex.quote(pidfile)}")
  return "\n".join(lines) + "\n"

def from_unit(path=UNIT):
  """`restrictions()` of the unit file at `path`."""
  service = parse_unit(pathlib.Path(path).read_text())
  missing = unaccounted(service)
  if missing:
    raise ValueError(
        f"{path} has directives tests/ui/shipped.py has no word for: "
        f"{', '.join(missing)}. Reproduce each in `launcher`, or name it "
        "in NOT_WITHOUT_SYSTEMD with why")
  return restrictions(service)

def main():
  """Print what the unit holds the console to, and the launcher."""
  held = from_unit()
  for key, value in held.items():
    print(f"{key}: {value}")
  print()
  print(launcher(held, ["/usr/bin/einheit-f-ui", "--port", "443"],
                 "/var/log/f/console-ui.log", "/run/console-ui.pid"))
  return 0

if __name__ == "__main__":
  sys.exit(main())
