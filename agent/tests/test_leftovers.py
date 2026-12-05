"""Another CNI's leftovers on the node: found, logged, reported."""

import logging

from f_agent import leftovers
from f_agent import status

def _tree(tmp_path, links=(), configs=()):
  net = tmp_path / "net"
  net.mkdir()
  for name in links:
    (net / name).mkdir()
  conf = tmp_path / "cni"
  conf.mkdir()
  for name in configs:
    (conf / name).write_text("{}")
  return str(conf), str(net)

def test_a_clean_node_has_nothing(tmp_path):
  conf, net = _tree(tmp_path, links=("eth0", "lo", "lxc1234"),
                    configs=("05-f.conflist", "10-kindnet.conflist"))
  assert leftovers.find(conf, net) == {"links": [], "configs": []}
  assert leftovers.check(conf, net) is None

def test_cilium_devices_and_its_conflist_are_found(tmp_path):
  conf, net = _tree(
    tmp_path, links=("eth0", "cilium_vxlan", "cilium_host", "cilium_net"),
    configs=("05-cilium.conflist", "05-f.conflist", ".hidden.conf"))
  found = leftovers.find(conf, net)
  assert found == {"links": ["cilium_host", "cilium_net", "cilium_vxlan"],
                   "configs": ["05-cilium.conflist"]}
  text = leftovers.message(found)
  assert "cilium_host, cilium_net, cilium_vxlan" in text
  assert "cilium-dbg post-uninstall-cleanup --all-state" in text
  assert "deploy/k8s/cilium-cleanup.yaml" in text
  assert "/etc/cni/net.d/05-cilium.conflist" in text
  assert text.endswith("kubernetes.md#from-cilium)")

def test_only_a_config_is_said_alone(tmp_path):
  conf, net = _tree(tmp_path, configs=("00-calico.conflist",))
  text = leftovers.message(leftovers.find(conf, net))
  assert "Cilium" not in text
  assert "00-calico.conflist" in text

def test_missing_directories_are_nothing(tmp_path):
  assert leftovers.find(str(tmp_path / "no"), str(tmp_path / "none")) == {
    "links": [], "configs": []}

def test_check_logs_an_error(tmp_path, caplog):
  conf, net = _tree(tmp_path, links=("cilium_host",))
  with caplog.at_level(logging.ERROR, logger="f-agent"):
    text = leftovers.check(conf, net)
  assert text
  assert "another CNI's leftovers" in caplog.text

def test_status_puts_leftovers_first():
  doc = {"fd": {"up": False}, "leftovers": "Cilium's datapath is here",
         "sync": {"last_ok_age_s": 1.0}, "cni": {"configured": True}}
  assert status.problems(doc)[0] == "Cilium's datapath is here"
