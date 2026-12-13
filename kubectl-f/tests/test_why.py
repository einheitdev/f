"""why: the error a down container's log ends on, in kubectl f status."""

import argparse
import io
import json

import pytest

from kubectl_f import kube
from kubectl_f import status
from kubectl_f import why

from fakes import FakeKube, daemonset, f_pod, node

FD_LOG = """\
[07:17:10 +00:00] [I] fd 0.14.0 starting
[07:17:11 +00:00] [E] bundle guard: bundle 'b1' has been started 2 times \
and the datapath never came up (last failure: sockets: connect4 on \
/host/sys/fs/cgroup already runs 'cil_sock4_conne' (id 812), which is not \
f's; refusing to translate the node's sockets on top of another load \
balancer. Remove it first.). It will not be tried again.
[07:17:11 +00:00] [I] fd exiting
"""

AGENT_TRACEBACK = """\
Traceback (most recent call last):
  File "/usr/bin/f-agent", line 8, in <module>
    sys.exit(main())
  File "/usr/lib/f_agent/agent.py", line 1341, in build_parser
    p.add_argument("--mtu", type=int, default=int(env("F_MTU", "0") or 0),
ValueError: invalid literal for int() with base 10: '1500b'
"""

AGENT_LOG = """\
2026-12-05 07:17:12,001 INFO f-agent: node w, zone pods
2026-12-05 07:17:12,002 ERROR f-agent: another CNI's leftovers: Cilium's \
datapath is still on this node (https://x/docs/kubernetes.md#from-cilium)
2026-12-05 07:17:14,003 INFO f-agent: waiting for fd on /run/f/control.sock
"""

@pytest.mark.parametrize("text, want", [
  (FD_LOG, "bundle guard: bundle 'b1'"),
  (AGENT_TRACEBACK, "ValueError: invalid literal for int() with base 10: "
                    "'1500b'"),
  (AGENT_LOG, "another CNI's leftovers"),
  ("[07:17:11 +00:00] [\x1b[31mC\x1b[m] boom\n", "boom"),
  ("2026-12-05 07:17:12,001 CRITICAL f-agent: gone\n", "gone"),
  # f-l7's, under a runtime profile that refuses bpf(2).
  ("info connected to fwd\nerror ring fwl_l7_ring0: Operation not "
   "permitted; bpf(2) is refused to f-l7\n",
   "ring fwl_l7_ring0: Operation not permitted"),
  ("all is well\n[07:17:10 +00:00] [I] fine\n", None),
  ("", None),
  (None, None),
])
def test_last_error(text, want):
  got = why.last_error(text)
  if want is None:
    assert got is None
  else:
    assert got.startswith(want)

def crashing_pod(node_name, container, message=None, ready_other=True):
  """An f pod whose `container` crashloops."""
  pod = f_pod(node_name)
  for c in pod["status"]["containerStatuses"]:
    if c["name"] == container:
      c.update(ready=False, restartCount=4,
               state={"waiting": {"reason": "CrashLoopBackOff"}},
               lastState={"terminated": {"exitCode": 1,
                                         **({"message": message}
                                            if message else {})}})
    else:
      c["ready"] = ready_other
  return pod

def test_a_crashed_container_is_read_from_its_previous_log():
  k = FakeKube()
  k.log_texts[("f-a", "fd", True)] = FD_LOG
  got = why.causes(k, "kube-system", crashing_pod("a", "fd"))
  assert list(got) == ["fd"]
  assert "cil_sock4_conne" in got["fd"]
  assert k.log_asks == [("kube-system", "f-a", "fd", True)]

def test_the_termination_message_spares_a_request():
  k = FakeKube()
  got = why.causes(k, "kube-system", crashing_pod(
    "a", "agent", message=AGENT_TRACEBACK))
  assert got["agent"].startswith("ValueError:")
  assert k.log_asks == []

def test_a_running_container_that_is_not_ready_is_read_now():
  k = FakeKube()
  pod = f_pod("a")
  agent = pod["status"]["containerStatuses"][1]
  agent.update(ready=False, restartCount=0)
  k.log_texts[("f-a", "agent", False)] = AGENT_LOG
  got = why.causes(k, "kube-system", pod)
  assert "leftovers" in got["agent"]
  assert ("kube-system", "f-a", "agent", False) in k.log_asks

def test_a_healthy_pod_asks_for_no_log():
  k = FakeKube()
  pod = f_pod("a")
  for c in pod["status"]["containerStatuses"]:
    c["restartCount"] = 0
  assert why.causes(k, "kube-system", pod) == {}
  assert k.log_asks == []

def test_a_log_kubectl_cannot_give_is_no_cause():
  k = FakeKube()
  assert why.causes(k, "kube-system", crashing_pod("a", "fd")) == {}

def test_a_crashing_init_container_is_read_too():
  k = FakeKube()
  pod = f_pod("a")
  pod["status"]["initContainerStatuses"] = [
    {"name": "bootstrap", "restartCount": 2,
     "state": {"waiting": {"reason": "CrashLoopBackOff"}}}]
  k.log_texts[("f-a", "bootstrap", True)] = (
    "2026-12-05 07:17:12,001 ERROR f-agent: bootstrap: fwl refused\n")
  assert why.causes(k, "kube-system", pod) == {
    "bootstrap": "bootstrap: fwl refused"}

def test_ciliums_leftovers_get_the_step():
  text = why.hint("sockets: connect4 ... already runs 'cil_sock4_conne' "
                  "(id 3)")
  assert "cilium-dbg post-uninstall-cleanup --all-state" in text
  assert "then delete this f pod" in text
  assert text.endswith("kubernetes.md#from-cilium")
  assert why.hint("ValueError: nope") is None

def test_the_agents_own_sentence_spares_the_hint():
  k = FakeKube()
  pod = crashing_pod("a", "fd", ready_other=False)
  pod["status"]["containerStatuses"][1]["restartCount"] = 0
  k.log_texts[("f-a", "fd", True)] = FD_LOG
  k.log_texts[("f-a", "agent", False)] = AGENT_LOG
  row = why.add({"problems": []}, k, "kube-system", pod)
  assert [p.split(":")[0] for p in row["problems"]] == [
    "agent's last error", "fd's last error"]

def _status(k):
  out = io.StringIO()
  rc = status.run(k, argparse.Namespace(namespace="kube-system",
                                        json=False), out)
  return rc, out.getvalue()

def _cluster(pods):
  objs = [node("a"), node("b"), daemonset("f", ready=1, desired=2),
          {"apiVersion": "v1", "kind": "ConfigMap",
           "metadata": {"name": "f-cni-config", "namespace": "kube-system"},
           "data": {}}] + pods

  def on_exec(ns, pod, argv, container):
    del ns, argv, container
    doc = {"node": pod[2:], "version": "0.15.0", "healthy": True,
           "problems": [], "policy": {"in_force": True}}
    return kube.Result(0, json.dumps(doc), "")
  return FakeKube(objs, on_exec=on_exec)

def test_status_says_why_fd_crashloops_and_what_to_run():
  k = _cluster([crashing_pod("a", "fd"), f_pod("b")])
  k.log_texts[("f-a", "fd", True)] = FD_LOG
  rc, text = _status(k)
  assert rc == 1
  assert "container fd waits: CrashLoopBackOff" in text
  assert "fd's last error: bundle guard: bundle 'b1'" in text
  assert "cilium-dbg post-uninstall-cleanup --all-state" in text

def test_status_json_carries_the_causes():
  k = _cluster([crashing_pod("a", "agent", message=AGENT_TRACEBACK),
                f_pod("b")])
  out = io.StringIO()
  status.run(k, argparse.Namespace(namespace="kube-system", json=True),
             out)
  rows = {r["node"]: r for r in json.loads(out.getvalue())["nodes"]}
  assert rows["a"]["causes"]["agent"].endswith("'1500b'")
  assert "causes" not in rows["b"]
