"""release_check.py's pure parts: the previous release, the jobs and
their commands, the counters."""

import argparse
import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import release_check as rc  # noqa: E402

TAGS = ["v0.2", "v0.9.0", "v0.10.0", "v0.11.0", "v0.12.0", "next"]

def test_the_previous_release_is_the_latest_tag_before():
  assert rc.previous_release(TAGS, "0.13.0-dev") == "0.12.0"
  assert rc.previous_release(TAGS, "0.12.0") == "0.11.0"
  assert rc.previous_release(TAGS, "0.11.0") == "0.10.0"
  with pytest.raises(ValueError):
    rc.previous_release(TAGS, "0.1.0")

def _args(jobs=(), helm="", ref="", proxy_image=""):
  return argparse.Namespace(
    kind="/t/kind", kubectl="/t/kubectl", helm=helm,
    proxy_image=proxy_image,
    image="docker.io/library/f:rc",
    compiler_image="docker.io/library/f-compiler:rc", from_version="0.12.0",
    ref=ref, cache="/c", prefix="e2erel", work="/w", jobs=list(jobs))

def test_every_job_by_default_helm_only_with_helm():
  names = [j.name for j in rc.jobs(_args())]
  assert names[:5] == list(rc.SHAPES)
  assert {"upgrade", "upgrade-wg", "firewall", "quickstart"} <= set(names)
  assert not any(n.startswith("ops-helm") for n in names)
  with_helm = [j.name for j in rc.jobs(_args(helm="/t/helm"))]
  assert {"ops-helm", "ops-helm-ds", "ops-helm-kp"} <= set(with_helm)

def test_unknown_jobs_are_refused():
  with pytest.raises(ValueError):
    rc.jobs(_args(jobs=["nope"]))
  with pytest.raises(ValueError):
    rc.jobs(_args(jobs=["ops-helm"]))

def test_every_job_deletes_its_own_cluster():
  for job in rc.jobs(_args(helm="/t/helm")):
    assert job.cleanup == ["/t/kind", "delete", "cluster", "--name",
                           f"e2erel-{job.name}"]

def test_a_verified_shape_sets_up_the_agents_between_the_runs():
  (job,) = rc.jobs(_args(jobs=["conf-wg"]))
  first, env, roll, suites, counters = job.steps
  assert first[-2:] == ["--focus", rc.QUICK]
  assert "--encryption" in first and "--cache" in first
  assert env[-3:] == ["-c", "agent", rc.VERIFY]
  assert roll[-3:] == ["status", "ds/f", "--timeout=600s"]
  assert suites[-1] == "--reuse"
  assert counters[2] == "incremental"

def test_the_dsr_shape_runs_kind_dsr_after_the_suites():
  (job,) = rc.jobs(_args(jobs=["conf-dsr"]))
  assert len(job.steps) == 3
  assert job.steps[2][1].endswith("kind_dsr.py")
  assert "nodeport-mode=dsr" in job.steps[0]

def test_script_jobs_pass_the_images_and_delete():
  jobs = {j.name: j for j in rc.jobs(_args(
    jobs=["masq-ds", "upgrade-wg", "quickstart"], ref="v0.12.0"))}
  masq = jobs["masq-ds"].steps[0]
  assert masq[1].endswith("kind_masq.py")
  assert masq[-2:] == ["--dual-stack", "--delete"]
  assert "docker.io/library/f:rc" in masq
  up = jobs["upgrade-wg"].steps[0]
  assert up[up.index("--from") + 1] == "0.12.0"
  assert "wireguard" in up
  quick = jobs["quickstart"].steps[0]
  assert quick[quick.index("--ref") + 1] == "v0.12.0"

def test_the_summary_names_what_failed():
  assert rc.summary([("a", 0, 1), ("b", 1, 1)]) == [
    "1 of 2 jobs passed", "FAILED: b"]
  assert rc.summary([("a", 0, 1)]) == ["1 of 1 jobs passed"]

METRICS = """\
# HELP f_agent_incremental_checks_total ...
f_agent_incremental_checks_total{result="equal"} 2113
f_agent_incremental_checks_total{result="differs"} 0
f_agent_incremental_passes_total 2200
"""

def test_incremental_counters_add_up_over_the_nodes():
  assert rc.incremental_differs([METRICS, METRICS]) == (4226, 0)
  bad = METRICS.replace('"differs"} 0', '"differs"} 2')
  assert rc.incremental_differs([METRICS, bad]) == (4228, 2)
  assert rc.incremental_differs([""]) == (0, 0)

def test_a_runs_settings_reach_the_suites_and_the_scripts_that_take_them():
  args = _args(jobs=["conf-ds", "conf-dsr", "services", "lb", "masq",
                     "cni"])
  args.set = ["nodeport-acceleration=xdp"]
  jobs = {j.name: j for j in rc.jobs(args)}
  for name in ("conf-ds", "conf-dsr"):
    runs = [s for s in jobs[name].steps
            if s[1].endswith("kind_conformance.py")]
    assert len(runs) == 2
    for step in runs:
      i = step.index("nodeport-acceleration=xdp")
      assert step[i - 1] == "--set"
  for name in ("services", "lb", "masq"):
    assert "nodeport-acceleration=xdp" in jobs[name].steps[0]
  assert "nodeport-acceleration=xdp" not in jobs["cni"].steps[0]
  assert "--set" not in rc.jobs(_args(jobs=["services"]))[0].steps[0]

def test_the_ingress_job_runs_kind_ingress_and_deletes_its_cluster():
  (job,) = rc.jobs(_args(jobs=["ingress"]))
  (step,) = job.steps
  assert step[1].endswith("tests/e2e/kind_ingress.py")
  assert step[-1] == "--delete"
  assert "--set" not in step

def test_the_proxy_jobs_run_kind_l7_proxy_only_with_a_proxy_image():
  names = [j.name for j in rc.jobs(_args())]
  assert not any(n.startswith("l7-proxy") for n in names)
  with pytest.raises(ValueError):
    rc.jobs(_args(jobs=["l7-proxy"]))
  jobs = {j.name: j for j in rc.jobs(_args(proxy_image="haproxy:rc"))}
  assert {"l7", "l7-proxy", "l7-proxy-tunwg"} <= set(jobs)
  (native,) = jobs["l7-proxy"].steps
  assert native[1].endswith("tests/e2e/kind_l7_proxy.py")
  assert native[native.index("--proxy-image") + 1] == "haproxy:rc"
  assert "docker.io/library/f:rc" in native
  assert native[-1] == "--delete" and "--routing" not in native
  (tunwg,) = jobs["l7-proxy-tunwg"].steps
  assert tunwg[tunwg.index("--routing") + 1] == "tunnel"
  assert tunwg[tunwg.index("--encryption") + 1] == "wireguard"
  assert jobs["l7-proxy"].cleanup[-1] == "e2erel-l7-proxy"

def test_the_gateway_jobs_run_kind_gateway_in_both_routings():
  native, tunnel = rc.jobs(_args(jobs=["gateway", "gateway-tun"]))
  assert native.steps[0][1].endswith("tests/e2e/kind_gateway.py")
  assert "--routing" not in native.steps[0]
  step = tunnel.steps[0]
  assert step[step.index("--routing") + 1] == "tunnel"
  assert step[-1] == "--delete"
