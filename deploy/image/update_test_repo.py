#!/usr/bin/env python3
"""A local, signed APT repository of f for the update walks, built the
way einheit.dev/repo is built and signed with a throwaway key.

  update_test_repo.py key --state DIR
      Make the throwaway signing key in DIR/gnupg (once), its public
      half as DIR/repo-key/key.asc. It is a test key: it lives in DIR
      and in the guests, and signs nothing else.

  update_test_repo.py repack --deb A.deb [--deb B.deb]... --version V
                             --out DIR [--changes TEXT] [--break-fd]
                             [--trip-guard]
      The packages at another version, as one set: each control file's
      Version, the relations between them (`(= old)` and the core's
      range of upstream versions) moved to V, and a section for V in
      each changelog the packages ship, so that the repository's
      `Changes` field has something to say. Replaces and Breaks stay:
      they name the past. --break-fd replaces the daemon (/usr/bin/fwd,
      or /usr/bin/fd before 0.17) with a program that exits 1: a new
      version whose datapath does not start. --trip-guard replaces it
      with one whose every start is also counted by fd's bundle guard,
      as a load the kernel refuses is: two starts quarantine the bundle
      the version going back loads too.

  update_test_repo.py build --pool DIR --out REPO --state DIR
                            --apt-repo-tool SITE/tools/apt_repo.py
                            [--prerelease NAME]...
      The repository of every .deb in --pool, written by the site's own
      apt_repo.build (two suites, the Changes field, Release signed as
      Release.gpg and InRelease) with the throwaway key.

Serve REPO's parent with `python3 -m http.server --bind 127.0.0.1`; a
guest on QEMU's user-mode network reaches it as http://10.0.2.2:PORT.
"""

import argparse
import hashlib
import importlib.util
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile

SIGNER = "test@f-update.invalid"
BROKEN_FD = ("#!/bin/sh\n"
             "echo 'fwd: broken on purpose by the update walk' >&2\n"
             "exit 1\n")
# A daemon whose `run` fails as a refused load does, counted in the
# record fd's bundle guard keeps (src/bundle_guard.cc); its other
# subcommands (fd.service's ExecStartPre and ExecStopPost) do nothing.
TRIP_GUARD_FD = '''#!/usr/bin/python3
"""fwd, broken on purpose by the update walk: its load is refused."""
import json
import os
import sys
import time
if "run" not in sys.argv[1:]:
  sys.exit(0)
d = os.environ.get("F_WALK_COMPILED", "/var/lib/f/compiled")
v = os.path.basename(os.readlink(os.path.join(d, "current")))
path = os.path.join(d, ".load-attempt.json")
try:
  with open(path, encoding="utf-8") as f:
    rec = json.load(f)
except (OSError, ValueError):
  rec = {}
now = int(time.time())
if rec.get("version") != v:
  rec = {"version": v, "attempts": 0, "first_s": now}
rec.update(attempts=rec["attempts"] + 1, last_s=now,
           last_error="fwd broken on purpose by the update walk: its "
           "load is refused")
with open(path, "w", encoding="utf-8") as f:
  json.dump(rec, f, indent=2)
print("fwd: broken on purpose by the update walk (load refused)",
      file=sys.stderr)
sys.exit(1)
'''
# The daemon's program, by its name since 0.17 and before.
DAEMONS = ("usr/bin/fwd", "usr/bin/fd")
# The control fields whose relations name the set's own version.
RELATIONS = ("Depends", "Pre-Depends", "Recommends")

def run(argv, **kw):
  """Run a command, checked, output captured as text."""
  return subprocess.run([str(a) for a in argv], check=True, text=True,
                        capture_output=True, **kw)

def gnupg_env(state):
  """The environment that points gpg at the throwaway keyring."""
  home = pathlib.Path(state) / "gnupg"
  return {**os.environ, "GNUPGHOME": str(home)}

def make_key(state):
  """The throwaway key, made once; the public key's path."""
  state = pathlib.Path(state)
  home = state / "gnupg"
  home.mkdir(parents=True, exist_ok=True)
  os.chmod(home, 0o700)
  env = gnupg_env(state)
  listed = subprocess.run(["gpg", "--batch", "--list-secret-keys", SIGNER],
                          env=env, capture_output=True, check=False)
  if listed.returncode != 0:
    run(["gpg", "--batch", "--passphrase", "", "--quick-gen-key",
         f"f-update test repository <{SIGNER}>", "ed25519", "sign", "30d"],
        env=env)
  keys = state / "repo-key"
  keys.mkdir(exist_ok=True)
  public = keys / "key.asc"
  public.write_text(run(["gpg", "--batch", "--armor", "--export", SIGNER],
                        env=env).stdout)
  return public

def add_section(changelog, version, changes, when="2026-12-08"):
  """`changelog` with a `## [version]` section on top of the releases."""
  label = version.split(":", 1)[-1].rsplit("-", 1)[0]
  section = f"## [{label}] - {when}\n\n{changes.strip()}\n\n"
  heads = [m for m in re.finditer(r"^## \[([^\]]+)\]", changelog, re.M)
           if m.group(1) != "Unreleased"]
  if not heads:
    return changelog.rstrip("\n") + "\n\n" + section
  at = heads[0].start()
  return changelog[:at] + section + changelog[at:]

def upstream(version):
  """The upstream part of a Debian version: no epoch, no revision."""
  version = version.split(":", 1)[-1]
  return version.rsplit("-", 1)[0] if "-" in version else version

def move_relations(text, old, new):
  """A control file's relation fields with `old` (the set's version)
  moved to `new`: `(= old)`, and the core's `(>= U)` and `(<< U.~)`
  of old's upstream version U. Replaces and Breaks are left alone."""
  old_u, new_u = upstream(old), upstream(new)
  out = []
  for line in text.splitlines():
    field = line.split(":", 1)[0]
    if field in RELATIONS:
      line = line.replace(f"(= {old})", f"(= {new})")
      line = line.replace(f"(>= {old_u})", f"(>= {new_u})")
      line = line.replace(f"(<< {old_u}.~)", f"(<< {new_u}.~)")
    out.append(line)
  return "\n".join(out) + "\n"

def repack(debs, version, out_dir, changes="", break_fd=False,
           trip_guard=False):
  """The packages `debs` (one path, or a list of a set's) as
  `version`; the new .debs' paths, or the one path for one path."""
  if isinstance(debs, (str, pathlib.Path)):
    return repack_set([debs], version, out_dir, changes, break_fd,
                      trip_guard)[0]
  return repack_set(debs, version, out_dir, changes, break_fd, trip_guard)

def repack_set(debs, version, out_dir, changes="", break_fd=False,
               trip_guard=False):
  """Each of `debs` as `version`; the new paths, in the same order."""
  return [repack_one(deb, version, out_dir, changes, break_fd, trip_guard)
          for deb in debs]

def repack_one(deb, version, out_dir, changes="", break_fd=False,
               trip_guard=False):
  """One package of a set as `version`; the new .deb's path. With
  `trip_guard` the daemon is TRIP_GUARD_FD, with `break_fd` BROKEN_FD."""
  out_dir = pathlib.Path(out_dir)
  out_dir.mkdir(parents=True, exist_ok=True)
  with tempfile.TemporaryDirectory(prefix="f-repack-") as tmp:
    tree = pathlib.Path(tmp) / "tree"
    run(["dpkg-deb", "-R", deb, tree])
    control = tree / "DEBIAN" / "control"
    text = control.read_text()
    old = re.search(r"^Version: (.*)$", text, re.M).group(1).strip()
    text = re.sub(r"^Version: .*$", f"Version: {version}", text,
                  flags=re.M)
    control.write_text(move_relations(text, old, version))
    package = re.search(r"^Package: (.*)$", text, re.M).group(1).strip()
    changed = []
    for log in sorted(tree.glob("usr/share/doc/*/changelog")):
      log.write_text(add_section(
        log.read_text(), version,
        changes or f"- {version}: a version made for the update walk"))
      changed.append(log)
    for daemon in DAEMONS:
      fd = tree / daemon
      if (break_fd or trip_guard) and fd.exists():
        fd.write_text(TRIP_GUARD_FD if trip_guard else BROKEN_FD)
        fd.chmod(0o755)
        changed.append(fd)
    sums = tree / "DEBIAN" / "md5sums"
    if sums.exists():
      lines = []
      for line in sums.read_text().splitlines():
        digest, name = line.split(None, 1)
        path = tree / name
        if path in changed:
          digest = hashlib.md5(path.read_bytes()).hexdigest()
        lines.append(f"{digest}  {name}")
      sums.write_text("\n".join(lines) + "\n")
    arch = run(["dpkg-deb", "-f", deb, "Architecture"]).stdout.strip()
    name = f"{package}_{version.replace(':', '%3a')}_{arch}.deb"
    out = out_dir / name
    run(["dpkg-deb", "--root-owner-group", "-Zxz", "-b", tree, out])
  return out

def build(pool, out, state, tool, prerelease=()):
  """The signed repository of every .deb in `pool`, by the site's
  apt_repo.build; (debs, archs)."""
  spec = importlib.util.spec_from_file_location("apt_repo", tool)
  apt_repo = importlib.util.module_from_spec(spec)
  spec.loader.exec_module(apt_repo)
  pool = pathlib.Path(pool)
  out = pathlib.Path(out)
  if out.exists():
    shutil.rmtree(out)
  env = gnupg_env(state)
  secret = run(["gpg", "--batch", "--armor", "--export-secret-keys",
                SIGNER], env=env).stdout
  public = pathlib.Path(state) / "repo-key" / "key.asc"

  def download(dest, _run):
    names = []
    for deb in sorted(pool.glob("*.deb")):
      shutil.copy(deb, dest)
      names.append((deb.name, deb.name in prerelease))
    return names
  return apt_repo.build(out, secret, public, SIGNER, download=download)

def main(argv=None):
  """Parse the command line and do what it names."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
  sub = ap.add_subparsers(dest="what", required=True)
  k = sub.add_parser("key")
  k.add_argument("--state", required=True)
  r = sub.add_parser("repack")
  r.add_argument("--deb", required=True, action="append")
  r.add_argument("--version", required=True)
  r.add_argument("--out", required=True)
  r.add_argument("--changes", default="")
  r.add_argument("--break-fd", action="store_true")
  r.add_argument("--trip-guard", action="store_true")
  b = sub.add_parser("build")
  b.add_argument("--pool", required=True)
  b.add_argument("--out", required=True)
  b.add_argument("--state", required=True)
  b.add_argument("--apt-repo-tool", required=True)
  b.add_argument("--prerelease", action="append", default=[])
  args = ap.parse_args(argv)
  if args.what == "key":
    print(make_key(args.state))
  elif args.what == "repack":
    for path in repack_set(args.deb, args.version, args.out, args.changes,
                           args.break_fd, args.trip_guard):
      print(path)
  else:
    debs, archs = build(args.pool, args.out, args.state,
                        args.apt_repo_tool, tuple(args.prerelease))
    print(f"{args.out}: {len(debs)} packages ({', '.join(archs)}), "
          f"signed by {SIGNER}")
  return 0

if __name__ == "__main__":
  sys.exit(main())
