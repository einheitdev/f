#!/usr/bin/env python3
"""The APT repository at https://einheit.dev/repo, from every release.

Run by .github/workflows/pages.yml after the site is built, into the
site's output, so the repository is published with the site:

  APT_GPG_KEY="$(cat secret.asc)" ci/apt_repo.py --out site/build/repo

Every release's `.deb` goes into pool/main, with a Packages index for
each architecture the packages are built for (amd64 today) and a
Release file signed with the key in APT_GPG_KEY (an armored secret
key), as Release.gpg and InRelease. Users trust the public half,
site/static/repo/key.gpg, which the site publishes as /repo/key.gpg.

Not an error, so that the site still deploys, and said as a GitHub
warning: APT_GPG_KEY not set, no site/static/repo/key.gpg yet, or no
release with a `.deb`. Each leaves the repository out. An error: a
public key that is not the secret key's, or a tool that fails.
"""
import argparse
import gzip
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile

REPO = pathlib.Path(__file__).resolve().parent.parent
PUBLIC_KEY = REPO / "site" / "static" / "repo" / "key.gpg"
SIGNER = "ci@einheit.dev"
ORIGIN = "einheit"
LABEL = "f"
SUITE = "stable"
COMPONENT = "main"

class Skip(Exception):
  """The repository is left out, for the reason given."""

def run(cmd, **kwargs):
  """subprocess.run, checked, with text output captured."""
  return subprocess.run(cmd, check=True, text=True, capture_output=True,
                        **kwargs)

def shown(path):
  """`path` relative to the repository when it is inside it."""
  try:
    return path.relative_to(REPO).as_posix()
  except ValueError:
    return str(path)

def primary_fingerprints(colons):
  """The primary keys' fingerprints in `gpg --with-colons` output: the
  `fpr` record that follows each `pub` or `sec` record."""
  out = []
  primary = False
  for line in colons.splitlines():
    fields = line.split(":")
    if fields[0] in ("pub", "sec"):
      primary = True
    elif fields[0] == "fpr" and primary:
      out.append(fields[9])
      primary = False
    elif fields[0] in ("sub", "ssb"):
      primary = False
  return out

def architectures(archs):
  """The binary-<arch> indices to write for packages of `archs`.

  An `all` package belongs in every index, so it adds none of its own;
  dpkg-scanpackages --arch puts it in each.
  """
  found = sorted({a for a in archs if a != "all"})
  if not found:
    raise Skip("no architecture-specific package")
  return found

def release_options(archs):
  """apt-ftparchive's -o options for the Release file."""
  fields = {"Suite": SUITE, "Codename": SUITE,
            "Architectures": " ".join(archs), "Components": COMPONENT,
            "Origin": ORIGIN, "Label": LABEL}
  out = []
  for name, value in fields.items():
    out += ["-o", f"APT::FTPArchive::Release::{name}={value}"]
  return out

def download_debs(pool, run=run):
  """Every release's .deb into `pool`; the names downloaded."""
  tags = run(["gh", "release", "list", "--limit", "1000", "--json",
              "tagName", "-q", ".[].tagName"]).stdout.split()
  for tag in tags:
    got = subprocess.run(
      ["gh", "release", "download", tag, "--pattern", "*.deb", "--dir",
       str(pool), "--skip-existing"], text=True, capture_output=True)
    # gh exits 1 for a release with no .deb (the earliest have none).
    if got.returncode != 0:
      print(f"::notice::{tag}: no .deb downloaded: "
            f"{got.stderr.strip()}")
  return sorted(p.name for p in pool.glob("*.deb"))

def import_key(secret, gnupghome, run=run):
  """Import the armored secret key; its primary fingerprints."""
  env = {**os.environ, "GNUPGHOME": str(gnupghome)}
  run(["gpg", "--batch", "--import"], input=secret, env=env)
  listing = run(["gpg", "--batch", "--with-colons",
                 "--list-secret-keys"], env=env).stdout
  return primary_fingerprints(listing)

def public_fingerprints(path, gnupghome, run=run):
  """The primary fingerprints of a public key file, not imported."""
  env = {**os.environ, "GNUPGHOME": str(gnupghome)}
  listing = run(["gpg", "--batch", "--with-colons", "--import-options",
                 "show-only", "--import", str(path)], env=env).stdout
  return primary_fingerprints(listing)

def build(out, secret, public_key=PUBLIC_KEY, signer=SIGNER, run=run,
          download=download_debs):
  """Write the signed repository into `out`. Raises Skip when it is
  left out."""
  if not secret:
    raise Skip("APT_GPG_KEY is not set")
  if not public_key.exists():
    raise Skip(f"{shown(public_key)} does not exist yet: nobody could "
               f"verify the repository")
  with tempfile.TemporaryDirectory(prefix="apt-gpg-") as home:
    os.chmod(home, 0o700)
    have = import_key(secret, home, run)
    published = public_fingerprints(public_key, home, run)
    if not set(have) & set(published):
      raise RuntimeError(
        f"APT_GPG_KEY ({', '.join(have)}) is not the key in "
        f"{public_key.name} ({', '.join(published)})")
    pool = out / "pool" / COMPONENT
    pool.mkdir(parents=True, exist_ok=True)
    debs = download(pool, run)
    if not debs:
      shutil.rmtree(out / "pool")
      raise Skip("no release has a .deb")
    archs = architectures(
      run(["dpkg-deb", "-f", str(pool / d), "Architecture"]).stdout.strip()
      for d in debs)
    dist = out / "dists" / SUITE
    for arch in archs:
      index = dist / COMPONENT / f"binary-{arch}"
      index.mkdir(parents=True, exist_ok=True)
      packages = run(["dpkg-scanpackages", "--multiversion", "--arch",
                      arch, f"pool/{COMPONENT}"], cwd=out).stdout
      (index / "Packages").write_text(packages, encoding="utf-8")
      with gzip.open(index / "Packages.gz", "wt", encoding="utf-8") as f:
        f.write(packages)
    release = run(["apt-ftparchive", *release_options(archs), "release",
                   "."], cwd=dist).stdout
    (dist / "Release").write_text(release, encoding="utf-8")
    env = {**os.environ, "GNUPGHOME": home}
    sign = ["gpg", "--batch", "--yes", "--armor", "--local-user", signer]
    run([*sign, "--detach-sign", "-o", "Release.gpg", "Release"],
        cwd=dist, env=env)
    run([*sign, "--clearsign", "-o", "InRelease", "Release"],
        cwd=dist, env=env)
  return debs, archs

def main(argv=None):
  """Build the repository, or say why it is left out."""
  ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
  ap.add_argument("--out", type=pathlib.Path, required=True,
                  help="Where the repository goes (site/build/repo)")
  ap.add_argument("--public-key", type=pathlib.Path, default=PUBLIC_KEY)
  ap.add_argument("--signer", default=SIGNER)
  args = ap.parse_args(argv)
  try:
    debs, archs = build(args.out, os.environ.get("APT_GPG_KEY", ""),
                        args.public_key.resolve(), args.signer)
  except Skip as e:
    print(f"::warning::APT repository left out: {e}")
    return 0
  print(f"apt_repo: {len(debs)} packages, {', '.join(archs)}, "
        f"signed by {args.signer}")
  return 0

if __name__ == "__main__":
  sys.exit(main())
