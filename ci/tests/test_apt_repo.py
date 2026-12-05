"""ci/apt_repo.py: when the repository is left out, and, where the
tools are installed, a real signed repository that verifies."""
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import apt_repo  # noqa: E402

COLONS = """\
sec:u:255:22:AAAA1111:1:::u:::scESC:::+:::ed25519:::0:
fpr:::::::::PRIMARY1:
grp:::::::::G1:
uid:u::::1::H::ci@einheit.dev::::::::::0:
ssb:u:255:18:BBBB2222:1::::::e:::+:::cv25519::
fpr:::::::::SUBKEY1:
pub:-:255:22:CCCC3333:1:::-:::scESC::::::ed25519:::0:
fpr:::::::::PRIMARY2:
"""

def test_primary_fingerprints():
  """Each primary key's fingerprint; a subkey's is not one."""
  assert apt_repo.primary_fingerprints(COLONS) == ["PRIMARY1", "PRIMARY2"]

def test_architectures():
  """One index per architecture; `all` packages go in each."""
  assert apt_repo.architectures(["amd64", "all", "amd64", "arm64"]) == [
    "amd64", "arm64"]
  with pytest.raises(apt_repo.Skip):
    apt_repo.architectures(["all"])

def test_release_options():
  """Origin einheit, Label f, suite and codename stable."""
  opts = apt_repo.release_options(["amd64"])
  assert opts[1::2] == [
    "APT::FTPArchive::Release::Suite=stable",
    "APT::FTPArchive::Release::Codename=stable",
    "APT::FTPArchive::Release::Architectures=amd64",
    "APT::FTPArchive::Release::Components=main",
    "APT::FTPArchive::Release::Origin=einheit",
    "APT::FTPArchive::Release::Label=f"]
  assert set(opts[0::2]) == {"-o"}

def never(*args, **kwargs):
  """A runner or downloader that must not be reached."""
  raise AssertionError(f"ran {args}")

def test_no_secret_is_a_skip(tmp_path):
  """Without APT_GPG_KEY nothing runs and nothing is written."""
  with pytest.raises(apt_repo.Skip, match="APT_GPG_KEY"):
    apt_repo.build(tmp_path / "repo", "", tmp_path / "key.gpg",
                   run=never, download=never)
  assert not (tmp_path / "repo").exists()

def test_no_public_key_is_a_skip(tmp_path):
  """A secret without its published public half is not used."""
  with pytest.raises(apt_repo.Skip, match="does not exist yet"):
    apt_repo.build(tmp_path / "repo", "secret", tmp_path / "key.gpg",
                   run=never, download=never)

def fake_gpg(secret_fprs, public_fprs):
  """A runner whose gpg lists the given fingerprints."""
  def run(cmd, **kwargs):
    if "--list-secret-keys" in cmd:
      out = "".join(f"sec:u:::::::::\nfpr:::::::::{f}:\n"
                    for f in secret_fprs)
    elif "show-only" in cmd:
      out = "".join(f"pub:-:::::::::\nfpr:::::::::{f}:\n"
                    for f in public_fprs)
    else:
      out = ""
    return subprocess.CompletedProcess(cmd, 0, out, "")
  return run

def test_wrong_public_key_is_an_error(tmp_path):
  """Signing with a key users do not have would break every apt
  update; it fails the deploy instead."""
  key = tmp_path / "key.gpg"
  key.write_text("public")
  with pytest.raises(RuntimeError, match="is not the key"):
    apt_repo.build(tmp_path / "repo", "secret", key,
                   run=fake_gpg(["A"], ["B"]), download=never)

def test_no_deb_is_a_skip(tmp_path):
  """No release with a .deb: no empty repository is left behind."""
  key = tmp_path / "key.gpg"
  key.write_text("public")
  with pytest.raises(apt_repo.Skip, match="no release"):
    apt_repo.build(tmp_path / "repo", "secret", key,
                   run=fake_gpg(["A"], ["A"]),
                   download=lambda pool, run: [])
  assert not (tmp_path / "repo" / "pool").exists()

def test_main_skips_with_a_warning(tmp_path, capsys, monkeypatch):
  """The workflow's view: exit 0 and a GitHub warning."""
  monkeypatch.delenv("APT_GPG_KEY", raising=False)
  assert apt_repo.main(["--out", str(tmp_path / "repo")]) == 0
  assert capsys.readouterr().out.startswith(
    "::warning::APT repository left out: APT_GPG_KEY is not set")

TOOLS = ("gpg", "gpgv", "dpkg-deb", "dpkg-scanpackages", "apt-ftparchive")

@pytest.mark.skipif(not all(shutil.which(t) for t in TOOLS),
                    reason="needs gpg, dpkg-dev and apt-utils")
def test_a_real_repository_verifies(tmp_path):
  """A throwaway key, one tiny .deb: the Release file is signed by the
  key users are given, and the index lists the package."""
  home = tmp_path / "gnupg"
  home.mkdir(mode=0o700)
  env = {**os.environ, "GNUPGHOME": str(home)}

  def gpg(*args, **kwargs):
    return subprocess.run(["gpg", "--batch", *args], env=env, check=True,
                          capture_output=True, **kwargs).stdout
  gpg("--passphrase", "", "--quick-gen-key", "test <ci@einheit.dev>",
      "ed25519", "sign", "1d")
  secret = gpg("--armor", "--export-secret-keys").decode()
  public = tmp_path / "key.gpg"
  public.write_bytes(gpg("--armor", "--export"))

  pkg = tmp_path / "pkg"
  (pkg / "DEBIAN").mkdir(parents=True)
  (pkg / "DEBIAN" / "control").write_text(
    "Package: f-firewall\nVersion: 0.15.0-1\nArchitecture: amd64\n"
    "Maintainer: test <ci@einheit.dev>\nDescription: test\n")
  deb = tmp_path / "f-firewall_0.15.0-1_amd64.deb"
  subprocess.run(["dpkg-deb", "--root-owner-group", "--build", str(pkg),
                  str(deb)], check=True, capture_output=True)

  def download(pool, run):
    shutil.copy(deb, pool)
    return [deb.name]
  out = tmp_path / "repo"
  debs, archs = apt_repo.build(out, secret, public, download=download)
  assert (debs, archs) == ([deb.name], ["amd64"])
  dist = out / "dists" / "stable"
  packages = (dist / "main" / "binary-amd64" / "Packages").read_text()
  assert "Package: f-firewall\nVersion: 0.15.0-1\n" in packages
  assert "Filename: pool/main/f-firewall_0.15.0-1_amd64.deb" in packages
  release = (dist / "Release").read_text()
  assert "\nOrigin: einheit\n" in release
  assert "\nLabel: f\n" in release
  keyring = tmp_path / "keyring.gpg"
  subprocess.run(["gpg", "--batch", "--dearmor", "-o", str(keyring),
                  str(public)], check=True, env=env)
  for args in (["Release.gpg", "Release"], ["InRelease"]):
    subprocess.run(["gpgv", "--keyring", str(keyring), *args],
                   cwd=dist, check=True, capture_output=True)
