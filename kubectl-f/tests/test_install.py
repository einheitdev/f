"""install: decide, apply, wait; or print and change nothing."""

import argparse
import io

from kubectl_f import __version__
from kubectl_f import install
from kubectl_f import platforms
from kubectl_f import render

from fakes import FakeKube, daemonset, node

def args(**kw):
  base = dict(platform="kind", encryption=None, set=None, image="",
              compiler_image="", pod_cidr_pool=None, dry_run=False,
              force=False, no_wait=False, timeout=60)
  base.update(kw)
  return argparse.Namespace(**base)

def kind_facts(**kw):
  return lambda _kube: platforms.Facts(
    nodes=[platforms.node_of(node("a"))],
    daemonsets=frozenset({"kube-proxy"}), **kw)

class Clock:
  def __init__(self):
    self.t = 0.0

  def __call__(self):
    return self.t

  def sleep(self, s):
    self.t += s

def test_a_dry_run_prints_and_changes_nothing():
  k = FakeKube()
  out = io.StringIO()
  rc = install.run(k, args(dry_run=True, set=["drop-events=on"],
                           image="f:dev"), out, gather=kind_facts())
  assert rc == 0 and k.applied == []
  text = out.getvalue()
  assert "kind: DaemonSet" in text and "drop-events: 'on'" in text
  assert "helm upgrade --install f" in text
  assert "config.drop-events=on" in text and "image.tag=dev" in text

def test_the_dry_runs_helm_command_pins_this_release():
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True), out, gather=kind_facts())
  # Without --version helm takes the newest chart, whatever this
  # kubectl-f rendered.
  assert f"--version {__version__}" in out.getvalue()

def test_errors_stop_the_install():
  k = FakeKube()
  out = io.StringIO()
  facts = kind_facts()

  def with_kindnet(kube):
    f = facts(kube)
    f.daemonsets = frozenset({"kindnet"})
    return f
  assert install.run(k, args(), out, gather=with_kindnet) == 1
  assert k.applied == [] and "Nothing was changed" in out.getvalue()

def test_a_bad_set_is_refused():
  out = io.StringIO()
  assert install.run(FakeKube(), args(set=["routes"]), out,
                     gather=kind_facts()) == 2

def test_an_unknown_key_is_an_error():
  out = io.StringIO()
  assert install.run(FakeKube(), args(set=["rotes=0"]), out,
                     gather=kind_facts()) == 1

def test_install_applies_and_waits_until_ready():
  k = FakeKube([node("a", ready=False)])
  clock = Clock()
  ticks = []

  def sleep(s):
    clock.sleep(s)
    ticks.append(s)
    if len(ticks) == 2:
      # The DaemonSet's pod is ready, the node Ready.
      k.put(daemonset("f", ready=1, desired=1))
      k.put(node("a"))
  out = io.StringIO()
  rc = install.run(k, args(), out, gather=kind_facts(), sleep=sleep,
                   clock=clock)
  assert rc == 0, out.getvalue()
  (applied,) = k.applied
  assert {o["kind"] for o in applied} >= {"DaemonSet", "ConfigMap"}
  assert "f is the cluster's network" in out.getvalue()

def test_install_gives_up_at_the_timeout():
  k = FakeKube([node("a")])
  clock = Clock()
  out = io.StringIO()
  rc = install.run(k, args(timeout=20), out, gather=kind_facts(),
                   sleep=clock.sleep, clock=clock)
  # Applied, but the fake's DaemonSet has no status: never ready.
  assert rc == 1 and "not ready after 20 s" in out.getvalue()

def test_readiness_names_what_is_missing():
  k = FakeKube([node("a", ready=False, taints=(platforms.TAINT,)),
                daemonset("f", ready=0, desired=1),
                {"apiVersion": "apps/v1", "kind": "Deployment",
                 "metadata": {"name": "coredns", "namespace": "kube-system"},
                 "status": {}}])
  left = install.readiness(k)
  assert "f ready on 0 of 1 nodes (0 updated)" in left
  assert "node a is not Ready" in left
  assert f"node a still has {platforms.TAINT}" in left
  assert "coredns is not available" in left
  assert install.readiness(FakeKube()) == ["the f DaemonSet does not exist"]

def test_the_cloud_steps_are_printed():
  out = io.StringIO()
  p = platforms.Plan("gke", render.Settings(), cloud=["do x"])
  install.say_cloud(p, out)
  assert "1. do x" in out.getvalue()

def _template_hash(objects):
  ds = render.find(objects, "DaemonSet", render.DAEMONSET)
  return ds["spec"]["template"]["metadata"]["annotations"][
    install.CONFIG_HASH]

def _applied_hash(**kw):
  k = FakeKube([node("a")])
  install.run(k, args(no_wait=True, **kw), io.StringIO(),
              gather=kind_facts())
  (applied,) = k.applied
  return _template_hash(applied)

def test_a_changed_setting_changes_the_pod_template():
  # The agents read f-cni-config only at start: an upgrade that changes
  # a setting must change the pod template, or nothing rolls (seen on
  # EKS, turning on encryption: wireguard over an installed f).
  plain = _applied_hash()
  assert plain == _applied_hash()
  assert plain != _applied_hash(encryption="wireguard")
  assert plain != _applied_hash(set=["drop-events=on"])

def test_the_hash_is_of_the_data_whatever_its_order():
  assert (install.config_hash({"a": "1", "b": "2"})
          == install.config_hash({"b": "2", "a": "1"}))
  assert install.config_hash({}) == install.config_hash(None)
  assert install.config_hash({"a": "1"}) != install.config_hash({"a": "2"})

def test_the_stamp_survives_a_template_without_annotations():
  # metrics-port: "0" removes the template's annotations.
  objects = render.render(render.Settings(config={"metrics-port": "0"}))
  install.stamp_config(objects)
  assert len(_template_hash(objects)) == 16

def test_a_dry_run_prints_the_hash():
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True), out, gather=kind_facts())
  assert install.CONFIG_HASH in out.getvalue()
