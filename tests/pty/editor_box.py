#!/usr/bin/env python3
"""Run the editor suites as root on a box with systemd: a container.

The sandbox `edit` runs an editor in from the console's terminal is a
transient systemd unit started by root (adapters/fw/policy_editor.h),
so its suite (suite_editor_sandbox.py) needs root and systemd as PID 1.
This builds a Debian trixie image with systemd and every editor `set
editor` offers, starts it with its own network namespace (never the
host's), mounts the checkout read-only at /src, and runs in it:

  - suite_editor_sandbox.py: the escapes, editor by editor;
  - suite_editor.py: `edit` over SSH, which needs the admin role;
  - test_fw_policy_editor: its root-only case.

The container is removed afterwards unless --keep is given.

  tests/pty/editor_box.py [--build-dir build] [--keep]
"""
import argparse
import os
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))

IMAGE = "f-editor-box"

DOCKERFILE = """\
FROM debian:trixie
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \\
    systemd systemd-sysv dbus libnss-systemd \\
    vim vim-tiny neovim nano emacs-nox mg zile \\
    python3 procps iproute2 curl ca-certificates \\
    libzmq5 libyaml-cpp0.8 libbpf1 libelf1t64 libsodium23 libargon2-1 \\
    libssl3t64 libcurl4t64 && apt-get clean
RUN systemctl mask getty@tty1.service console-getty.service \\
    systemd-firstboot.service systemd-logind.service || true
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
"""


def run(argv, **kw):
  """Run a command, echoing it."""
  print("+ " + " ".join(argv), flush=True)
  return subprocess.run(argv, check=False, **kw)


def build_image():
  """Build the image from DOCKERFILE."""
  with tempfile.TemporaryDirectory() as ctx:
    with open(os.path.join(ctx, "Dockerfile"), "w", encoding="utf-8") as f:
      f.write(DOCKERFILE)
    return run(["docker", "build", "-q", "-t", IMAGE, ctx]).returncode == 0


def image_ready():
  """True once the image exists, building it if it does not."""
  have = subprocess.run(["docker", "image", "inspect", IMAGE],
                        capture_output=True, check=False).returncode == 0
  return have or build_image()


def start(name):
  """Start the container and wait for systemd to come up."""
  rc = run(["docker", "run", "-d", "--name", name, "--privileged",
            "--cgroupns=private", "--tmpfs", "/run", "--tmpfs", "/run/lock",
            "-v", f"{ROOT}:/src:ro", IMAGE],
           stdout=subprocess.DEVNULL).returncode
  if rc != 0:
    return False
  for _ in range(60):
    state = subprocess.run(
        ["docker", "exec", name, "systemctl", "is-system-running"],
        capture_output=True, text=True, check=False).stdout.strip()
    if state in ("running", "degraded"):
      return True
    time.sleep(1)
  return False


def main():
  """Build, start, run the suites, and report."""
  ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
  ap.add_argument("--build-dir", default="build",
                  help="the build tree, relative to the checkout")
  ap.add_argument("--keep", action="store_true",
                  help="leave the container running afterwards")
  args = ap.parse_args()
  build = f"/src/{args.build_dir}"
  cli_dir = f"{build}/_deps/einheit_cli-src"
  if not build_image():
    return 2
  name = f"f-editor-box-{os.getpid()}"
  if not start(name):
    run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL)
    return 2
  failed = 0
  try:
    env = ["-e", f"F_CLI_DIR={cli_dir}"]
    for argv in (
        ["python3", "/src/tests/pty/suite_editor_sandbox.py",
         f"{build}/einheit-f"],
        ["python3", "/src/tests/pty/suite_editor.py", f"{build}/einheit-f"],
        [f"{build}/tests/test_fw_policy_editor"]):
      if run(["docker", "exec"] + env + [name] + argv).returncode != 0:
        failed += 1
  finally:
    if not args.keep:
      run(["docker", "rm", "-f", name], stdout=subprocess.DEVNULL)
  return 1 if failed else 0


if __name__ == "__main__":
  sys.exit(main())
