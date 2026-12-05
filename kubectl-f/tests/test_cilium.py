"""cilium: Cilium's policies and nodes, left in the API, said aloud."""

import argparse
import io
import json

from kubectl_f import cilium
from kubectl_f import install
from kubectl_f import kube
from kubectl_f import platforms
from kubectl_f import status

from fakes import FakeKube, daemonset, f_pod, node

def cnp(namespace, name):
  return {"apiVersion": "cilium.io/v2", "kind": "CiliumNetworkPolicy",
          "metadata": {"namespace": namespace, "name": name},
          "spec": {"endpointSelector": {}}}

def ccnp(name):
  return {"apiVersion": "cilium.io/v2",
          "kind": "CiliumClusterwideNetworkPolicy",
          "metadata": {"name": name}, "spec": {}}

def cilium_node(name):
  return {"apiVersion": "cilium.io/v2", "kind": "CiliumNode",
          "metadata": {"name": name}, "spec": {}}

def test_no_cilium_no_words():
  k = FakeKube()
  assert cilium.policies(k) == ([], [])
  assert cilium.policy_warning([], []) is None
  assert cilium.install_warnings(k, frozenset()) == []

def test_a_missing_crd_is_none_of_them():
  class NoCrd(FakeKube):
    def items(self, kind, namespace=None, selector=None):
      if kind.startswith("cilium"):
        raise kube.KubectlError(["get", kind], 1, "doesn't have a "
                                "resource type")
      return super().items(kind, namespace, selector)
  assert cilium.policies(NoCrd()) == ([], [])

def test_the_warning_counts_and_names_them():
  k = FakeKube([cnp("shop", "client-egress"), cnp("shop", "web-in")])
  text = cilium.policy_warning(*cilium.policies(k))
  assert text.startswith(
    "2 CiliumNetworkPolicies (shop/client-egress, shop/web-in) and 0 "
    "CiliumClusterwideNetworkPolicies exist and are NOT enforced by f")
  assert "kubernetes.md#ciliums-policies" in text

def test_one_of_each_is_singular_and_many_are_cut_short():
  text = cilium.policy_warning(["a/b"], ["c"])
  assert "1 CiliumNetworkPolicy (a/b) and 1 " \
         "CiliumClusterwideNetworkPolicy (c)" in text
  many = [f"ns/p{i}" for i in range(12)]
  assert "and 4 more" in cilium.policy_warning(many, [])

def test_leftover_nodes_only_once_cilium_is_gone():
  k = FakeKube([cilium_node("w1"), cilium_node("cp")])
  assert cilium.leftover_nodes(k, frozenset({"cilium"})) == []
  assert cilium.leftover_nodes(k, frozenset()) == ["cp", "w1"]
  text = cilium.node_warning(["cp", "w1"])
  assert "(cp, w1)" in text and "cilium-dbg post-uninstall-cleanup" in text
  assert "kubernetes.md#from-cilium" in text
  # On an upgrade the nodes are f's: only the policies are said.
  k.put(cnp("shop", "x"))
  got = cilium.install_warnings(k, frozenset(), f_installed=True)
  assert len(got) == 1 and "CiliumNetworkPolicy" in got[0]

def test_install_warns_of_both():
  k = FakeKube([cnp("shop", "client-egress"), cilium_node("a")])
  out = io.StringIO()
  facts = platforms.Facts(nodes=[platforms.node_of(node("a"))],
                          daemonsets=frozenset({"kube-proxy"}))
  args = argparse.Namespace(
    platform="kind", encryption=None, set=None, image="f:x",
    compiler_image="fc:x", pod_cidr_pool=None, dry_run=True, force=False,
    no_wait=False, timeout=60)
  install.run(k, args, out, gather=lambda _k: facts)
  text = out.getvalue()
  assert "WARNING: 1 CiliumNetworkPolicy (shop/client-egress)" in text
  assert "WARNING: Cilium was removed, but its CiliumNode objects remain " \
         "(a)" in text

def test_status_makes_it_a_problem():
  objs = [node("a"), f_pod("a"), daemonset("f", ready=1, desired=1),
          cnp("shop", "client-egress"), ccnp("deny-world")]

  def on_exec(ns, pod, argv, container):
    del ns, pod, argv, container
    return kube.Result(0, json.dumps({"node": "a", "healthy": True,
                                      "problems": []}), "")
  k = FakeKube(objs, on_exec=on_exec)
  out = io.StringIO()
  rc = status.run(k, argparse.Namespace(namespace="kube-system",
                                        json=False), out)
  assert rc == 1
  assert ("1 CiliumNetworkPolicy (shop/client-egress) and 1 "
          "CiliumClusterwideNetworkPolicy (deny-world) exist and are NOT "
          "enforced by f") in out.getvalue()
