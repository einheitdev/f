"""f-kubernetes' postrm: removing it takes f's CNI configuration with it."""

import json
import os
import pathlib
import subprocess

import pytest

SCRIPTS = pathlib.Path(__file__).resolve().parents[1] / "debian"
POSTRM = SCRIPTS / "kubernetes" / "postrm"

def _root(tmp_path, plugin_type="f-cni"):
  conf = tmp_path / "etc" / "cni" / "net.d"
  bins = tmp_path / "opt" / "cni" / "bin"
  conf.mkdir(parents=True)
  bins.mkdir(parents=True)
  # As f-agent writes it (node.write_conflist: indent 2, sorted keys).
  doc = {"cniVersion": "1.0.0", "name": "f",
         "plugins": [{"type": plugin_type, "zone": "pods"}]}
  (conf / "05-f.conflist").write_text(
    json.dumps(doc, indent=2, sort_keys=True) + "\n")
  (conf / "10-other.conflist").write_text("{}\n")
  (bins / "f-cni").write_text("")
  (bins / "bridge").write_text("")
  return conf, bins

def _run(tmp_path, *args):
  env = dict(os.environ, DPKG_ROOT=str(tmp_path))
  subprocess.run(["/bin/sh", str(POSTRM), *args], check=True, env=env)

@pytest.mark.parametrize("action", ["remove", "purge"])
def test_remove_and_purge_take_the_cni_files(tmp_path, action):
  conf, bins = _root(tmp_path)
  _run(tmp_path, action)
  assert not (conf / "05-f.conflist").exists()
  assert not (bins / "f-cni").exists()
  # Nobody else's.
  assert (conf / "10-other.conflist").exists()
  assert (bins / "bridge").exists()

def test_an_upgrade_leaves_them(tmp_path):
  conf, bins = _root(tmp_path)
  _run(tmp_path, "upgrade", "0.5.0")
  assert (conf / "05-f.conflist").exists()
  assert (bins / "f-cni").exists()

def test_a_conflist_of_that_name_for_another_plugin_stays(tmp_path):
  conf, _bins = _root(tmp_path, plugin_type="bridge")
  _run(tmp_path, "remove")
  assert (conf / "05-f.conflist").exists()

def test_nothing_there_is_not_an_error(tmp_path):
  _run(tmp_path, "purge")

@pytest.mark.parametrize("component", ["core", "cli", "console",
                                       "appliance"])
def test_the_other_packages_leave_the_cni_files(tmp_path, component):
  """Only f-kubernetes has a say about the CNI's files: removing the
  CLI from a node is not removing its network."""
  conf, bins = _root(tmp_path)
  env = dict(os.environ, DPKG_ROOT=str(tmp_path))
  subprocess.run(["/bin/sh", str(SCRIPTS / component / "postrm"), "purge"],
                 check=True, env=env)
  assert (conf / "05-f.conflist").exists()
  assert (bins / "f-cni").exists()
