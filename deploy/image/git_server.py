#!/usr/bin/env python3
"""A git server over SSH in a container, for f-history's push: the
deploy-key test and the KVM walk push to it, never to a real host.

  git_server.py up --name NAME --port PORT    build (once) and start it
  git_server.py key --name NAME FILE.pub      let that key push
  git_server.py log --name NAME REPO BRANCH   `git log` of what landed
  git_server.py down --name NAME              stop and remove it

The container is debian:trixie with openssh-server and git, on docker's
own bridge (never the host's network), its SSH published on this
machine's loopback only (127.0.0.1:PORT). A QEMU guest with user-mode
networking reaches it as 10.0.2.2:PORT. One user, `git`, whose shell is
git-shell; repositories are made bare under /srv/git.
"""

import argparse
import os
import subprocess
import sys
import time

IMAGE = "f-test-gitserver:2"
DOCKERFILE = """FROM debian:trixie
RUN apt-get update -q && \\
    DEBIAN_FRONTEND=noninteractive apt-get install -y -q \\
      --no-install-recommends openssh-server git && \\
    rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /usr/bin/git-shell git && mkdir -p /srv/git /run/sshd \\
    /home/git/.ssh && chown -R git:git /srv/git /home/git/.ssh && \\
    chmod 700 /home/git/.ssh && \\
    printf 'PasswordAuthentication no\\nPermitRootLogin no\\n' \\
      > /etc/ssh/sshd_config.d/f-test.conf
# Host keys of its own for every container: the package made some when
# the image was built, and two servers must not share them.
CMD ["/bin/sh", "-c", "rm -f /etc/ssh/ssh_host_* && ssh-keygen -A && \\
exec /usr/sbin/sshd -D -e"]
"""

def run(argv, check=True, stdin=None, env=None):
  """Run a command; its result."""
  r = subprocess.run(argv, text=True, capture_output=True, input=stdin,
                     check=False, env={**os.environ, **(env or {})})
  if check and r.returncode != 0:
    raise RuntimeError(f"{' '.join(argv)}: {r.stderr.strip()[-400:]}")
  return r

def build():
  """The image, once."""
  if run(["docker", "image", "inspect", IMAGE], check=False).returncode:
    # The classic builder: buildx keeps a lock in ~/.docker that a
    # sandboxed run may not write.
    run(["docker", "build", "-q", "-t", IMAGE, "-"], stdin=DOCKERFILE,
        env={"DOCKER_BUILDKIT": "0"})

def up(name, port, repos=("config.git",)):
  """Start the server; the host keys' fingerprints it serves."""
  build()
  down(name)
  run(["docker", "run", "-d", "--name", name, "-p",
       f"127.0.0.1:{port}:22", IMAGE])
  for repo in repos:
    run(["docker", "exec", "-u", "git", name, "git", "init", "-q",
         "--bare", f"/srv/git/{repo}"])
  # The container makes its host keys as it starts: wait for sshd.
  for _ in range(60):
    if run(["docker", "exec", name, "sh", "-c", "pgrep -x sshd"],
           check=False).returncode == 0:
      break
    time.sleep(0.5)
  return run(["docker", "exec", name, "sh", "-c",
              "for k in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf "
              "$k; done"]).stdout.strip().splitlines()

def key(name, pub):
  """Let `pub` (a public key's text) push."""
  run(["docker", "exec", "-i", "-u", "git", name, "sh", "-c",
       "cat >> /home/git/.ssh/authorized_keys && chmod 600 "
       "/home/git/.ssh/authorized_keys"], stdin=pub.strip() + "\n")

def log(name, repo, branch, fmt="%H %an <%ae> %s"):
  """What landed on `branch`: `git log` lines, newest first."""
  r = run(["docker", "exec", "-u", "git", name, "git",
           f"--git-dir=/srv/git/{repo}", "log", f"--format={fmt}", branch],
          check=False)
  return r.stdout.strip().splitlines() if r.returncode == 0 else []

def down(name):
  """Stop and remove the container."""
  run(["docker", "rm", "-f", name], check=False)

def main():
  """The command line."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("what", choices=["up", "key", "log", "down"])
  ap.add_argument("args", nargs="*")
  ap.add_argument("--name", required=True)
  ap.add_argument("--port", type=int, default=0)
  a = ap.parse_args()
  if a.what == "up":
    print("\n".join(up(a.name, a.port)))
  elif a.what == "key":
    with open(a.args[0], encoding="utf-8") as f:
      key(a.name, f.read())
  elif a.what == "log":
    print("\n".join(log(a.name, a.args[0], a.args[1])))
  else:
    down(a.name)
  return 0

if __name__ == "__main__":
  sys.exit(main())
