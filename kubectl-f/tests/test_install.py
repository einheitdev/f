"""install: decide, apply, wait; or print and change nothing."""

import argparse
import io

import pytest

from kubectl_f import install
from kubectl_f import platforms
from kubectl_f import render

from fakes import FakeKube, daemonset, node

@pytest.fixture(autouse=True)
def released(monkeypatch):
  """A release's kubectl-f, whose images a registry has: a development
  build's refusal is its own test's."""
  monkeypatch.setattr(install, "VERSION", "0.12.0")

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

def test_l7_adds_f_l7_and_says_so():
  k = FakeKube()
  out = io.StringIO()
  rc = install.run(k, args(dry_run=True, l7=True, image="f:dev"), out,
                   gather=kind_facts())
  assert rc == 0 and k.applied == []
  text = out.getvalue()
  assert "Layer 7: f-l7 beside fd on every node (--l7)" in text
  assert "- name: l7\n" in text and "/usr/bin/f-l7" in text
  assert "--set l7.enabled=true" in text
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True), out, gather=kind_facts())
  assert "/usr/bin/f-l7" not in out.getvalue()

def test_l7_workers_are_f_l7s_argument_and_the_charts_value():
  out = io.StringIO()
  rc = install.run(FakeKube(), args(dry_run=True, l7=True, l7_workers=4,
                                    image="f:dev"), out, gather=kind_facts())
  assert rc == 0
  text = out.getvalue()
  assert "f-l7 workers: 4 (--l7-workers)" in text
  assert "--set-string l7.workers=4" in text
  assert '- --workers\n' in text and "- '4'\n" in text
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True, l7=True, image="f:dev"), out,
              gather=kind_facts())
  text = out.getvalue()
  assert "one a CPU, at most 4 (f-l7's default)" in text
  assert "--workers" not in text and "l7.workers" not in text

@pytest.mark.parametrize("n", [0, 5])
def test_l7_workers_past_the_rings_are_refused(n):
  out = io.StringIO()
  k = FakeKube()
  rc = install.run(k, args(l7=True, l7_workers=n, image="f:dev"), out,
                   gather=kind_facts())
  assert rc != 0 and k.applied == []
  assert f"--l7-workers is 1 to 4, not {n}" in out.getvalue()

def test_l7_workers_without_l7_are_refused():
  out = io.StringIO()
  k = FakeKube()
  rc = install.run(k, args(l7_workers=2, image="f:dev"), out,
                   gather=kind_facts())
  assert rc != 0 and k.applied == []
  assert "--l7-workers sets f-l7's workers: it needs --l7" in out.getvalue()

def test_l7s_bound_on_table_entries_is_its_argument_and_the_charts_value():
  out = io.StringIO()
  rc = install.run(FakeKube(), args(dry_run=True, l7=True,
                                    l7_max_table_entries=200000,
                                    image="f:dev"), out, gather=kind_facts())
  assert rc == 0
  text = out.getvalue()
  assert "f-l7 table entries: at most 200000 (--l7-max-table-entries)" in text
  assert "l7.maxTableEntries=200000" in text
  assert "- --max-table-entries\n" in text and "- '200000'\n" in text
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True, l7=True, image="f:dev"), out,
              gather=kind_facts())
  assert "--max-table-entries" not in out.getvalue()

@pytest.mark.parametrize("kw,said", [
  ({"l7": True, "l7_max_table_entries": 0},
   "--l7-max-table-entries is at least 1, not 0"),
  ({"l7_max_table_entries": 10},
   "--l7-max-table-entries bounds f-l7's tables: it needs --l7")])
def test_l7s_bound_is_refused_without_l7_or_below_one(kw, said):
  out = io.StringIO()
  k = FakeKube()
  rc = install.run(k, args(image="f:dev", **kw), out, gather=kind_facts())
  assert rc != 0 and k.applied == []
  assert said in out.getvalue()

def test_the_dry_runs_helm_command_pins_this_release():
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True), out, gather=kind_facts())
  # Without --version helm takes the newest chart, whatever this
  # kubectl-f rendered.
  assert "--version 0.12.0" in out.getvalue()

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

def test_a_bad_value_is_refused_naming_its_key():
  for force in (False, True):
    out = io.StringIO()
    k = FakeKube()
    assert install.run(k, args(set=["routing=tunel"], force=force), out,
                       gather=kind_facts()) == 1
    assert 'routing: "tunel" is not native or tunnel' in out.getvalue()
    assert "Nothing was changed" in out.getvalue()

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

def test_each_chosen_setting_says_why():
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True, set=["drop-events=on"]), out,
              gather=kind_facts(api_endpoints=(("172.18.0.3", 6443),)))
  text = out.getvalue()
  assert ("    nodeports=1 (f translates NodePorts; kube-proxy's rules then "
          "see them translated)") in text
  assert "    drop-events=on (--set)" in text

def test_without_kube_proxy_the_reason_says_so():
  def facts(_kube):
    return platforms.Facts(nodes=[platforms.node_of(node("a"))],
                           api_endpoints=(("172.18.0.3", 6443),))
  out = io.StringIO()
  install.run(FakeKube(), args(dry_run=True), out, gather=facts)
  text = out.getvalue()
  assert "    nodeports=1 (f translates NodePorts; kube-proxy is absent)" \
    in text
  assert "    api-host=172.18.0.3 (the API server's address, for a new " \
    "node's agent" in text

def test_a_development_build_needs_images(monkeypatch):
  monkeypatch.setattr(install, "VERSION", "0.13.0-dev")
  k = FakeKube()
  out = io.StringIO()
  assert install.run(k, args(), out, gather=kind_facts()) == 1
  assert k.applied == []
  assert ("this kubectl-f is a development build (0.13.0-dev), and no "
          "registry has images tagged 0.13.0-dev") in out.getvalue()
  out = io.StringIO()
  assert install.run(k, args(image="f:dev", compiler_image="fc:dev",
                             no_wait=True), out, gather=kind_facts()) == 0

def test_a_helm_install_is_left_to_helm():
  k = FakeKube()
  out = io.StringIO()
  facts = kind_facts(f_installed=True, helm_release="f",
                     helm_namespace="kube-system", f_version="0.13.0")
  assert install.run(k, args(set=["flow-records=100"]), out,
                     gather=facts) == 1
  assert k.applied == []
  text = out.getvalue()
  # The refusal is the first thing said: no plan that reads as an
  # upgrade before it.
  assert text.startswith("ERROR: f was installed with Helm (release f in "
                         "kube-system)")
  assert "upgrade (the DaemonSet rolls" not in text
  assert "Nothing was changed." in text
  # Pinned to the release f runs: a hint must not upgrade f as well.
  assert ("helm upgrade f oci://ghcr.io/einheitdev/charts/f --version "
          "0.13.0 --namespace kube-system --reuse-values --set-string "
          "config.flow-records=100") in text
  assert install.run(k, args(set=["flow-records=100"], force=True,
                             no_wait=True), io.StringIO(),
                     gather=facts) == 0
  assert k.applied

def test_a_dry_run_on_a_helm_install_still_prints_the_helm_command():
  k = FakeKube()
  out = io.StringIO()
  facts = kind_facts(f_installed=True, helm_release="cni",
                     helm_namespace="kube-system")
  rc = install.run(k, args(dry_run=True, set=["flow-records=on"]), out,
                   gather=facts)
  text = out.getvalue()
  assert rc == 1 and k.applied == []
  assert ("# helm upgrade --install cni oci://ghcr.io/einheitdev/charts/f "
          "--namespace kube-system --version 0.12.0") in text
  assert "config.flow-records=on" in text
  assert "would stop at the errors above" in text

def test_applying_says_what_it_applies():
  out = io.StringIO()
  install.run(FakeKube(), args(no_wait=True), out, gather=kind_facts())
  assert ("Applying f 0.12.0 with these settings: the DaemonSet f in "
          "kube-system, its RBAC, the FQDNPolicy, FirewallPolicy and "
          "LoadBalancerPool CRDs, and f-cni-config") in out.getvalue()
  assert "deploy/k8s" not in out.getvalue()

def test_the_development_build_hint_is_a_url(monkeypatch):
  monkeypatch.setattr(install, "VERSION", "0.13.0-dev")
  out = io.StringIO()
  install.run(FakeKube(), args(), out, gather=kind_facts())
  assert ("https://github.com/einheitdev/f/blob/master/docs/"
          "quickstart-kind.md#2-install-f") in out.getvalue()

def test_the_image_options_are_described_in_users_terms():
  from kubectl_f import cli
  sub = next(a for a in cli.build_parser()._actions
             if a.dest == "command").choices["install"]
  helps = {a.dest: a.help for a in sub._actions}
  assert helps["image"].startswith("the image of f's datapath")
  assert helps["compiler_image"].startswith(
    "the image of f's node agent and policy compiler")
