"""The CNI configuration and the routes to other nodes' pods."""

import json

from f_agent import model
from f_agent import node

def test_the_conflist_names_f_cni_and_the_nodes_podcidr(tmp_path):
  doc = node.conflist("10.244.3.0/24", mtu=1450)
  assert doc["cniVersion"] == "1.0.0"
  (plugin,) = doc["plugins"]
  assert plugin["type"] == "f-cni"
  assert plugin["ipam"]["type"] == "host-local"
  assert plugin["ipam"]["ranges"] == [[{"subnet": "10.244.3.0/24"}]]
  assert plugin["mtu"] == 1450
  assert node.write_conflist(str(tmp_path), doc)
  assert not node.write_conflist(str(tmp_path), doc)
  written = json.loads((tmp_path / node.CONFLIST).read_text())
  assert written == doc
  node.remove_conflist(str(tmp_path))
  assert not (tmp_path / node.CONFLIST).exists()

def test_routes_follow_the_other_nodes():
  nodes = {
    "a": model.Node("a", ("172.18.0.2",), "10.244.0.0/24"),
    "b": model.Node("b", ("172.18.0.3",), "10.244.1.0/24"),
    "c": model.Node("c", ("172.18.0.4",), ""),
  }
  table = {"10.244.9.0/24": "172.18.0.9", "10.244.1.0/24": "172.18.0.99"}
  ran = []

  def run(argv):
    ran.append(argv)
    if argv[:3] == ["ip", "-j", "-4"]:
      return json.dumps([{"dst": d, "gateway": g} for d, g in table.items()])
    return ""
  changes = node.sync_routes(nodes, "a", run)
  assert changes == ["+10.244.1.0/24 via 172.18.0.3", "-10.244.9.0/24"]
  assert ["ip", "-4", "route", "replace", "10.244.1.0/24", "via",
          "172.18.0.3", "proto", str(node.ROUTE_PROTO)] in ran
  assert ["ip", "-4", "route", "del", "10.244.9.0/24", "proto",
          str(node.ROUTE_PROTO)] in ran
