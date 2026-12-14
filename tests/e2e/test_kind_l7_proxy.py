"""kind_l7_proxy.py's own parts: the policy, the proxy it deploys, and
how it reads the proxy's log."""

import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "agent"))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2] / "fwl"))
import kind_l7_proxy as kp  # noqa: E402

from f_agent import firewall  # noqa: E402

class _Run:
  """kubectl, answering `logs` with `text`."""

  def __init__(self, text):
    self.text = text
    self.asked = []

  def k(self, *argv, **_kw):
    self.asked.append(argv)
    return self.text

def test_the_policy_passes_the_agents_check():
  doc = kp.FIREWALL
  c = firewall.check(firewall.FirewallPolicy(doc["metadata"]["name"],
                                             doc["spec"]))
  assert c.ok, firewall.format_check(c)
  assert [r.proxy for r in c.embedded.by_name()] == ["", "squid"]
  assert c.embedded.upstreams[0].service == (kp.PROXY_NS, kp.PROXY_NAME)

def test_the_proxy_reads_proxy_v2_and_logs_what_it_says():
  cfg = kp.haproxy_cfg("172.18.0.9")
  assert f"bind :::{kp.PROXY_PORT} v4v6 accept-proxy" in cfg
  assert "authority=%[fc_pp_authority]" in cfg
  assert "server s 172.18.0.9:443" in cfg
  objs = kp.proxy_objects("n2", "haproxy:x", "172.18.0.9")["items"]
  kinds = [o["kind"] for o in objs]
  assert kinds == ["Namespace", "ConfigMap", "Deployment", "Service"]
  svc = objs[-1]
  assert svc["spec"]["ports"][0]["port"] == kp.PROXY_PORT
  pod = objs[2]["spec"]["template"]["spec"]
  assert pod["nodeName"] == "n2"
  assert pod["containers"][0]["imagePullPolicy"] == "Never"

def test_the_log_is_read_by_its_fields():
  run = _Run("[NOTICE] started\n"
             "tls src=10.244.1.5 sport=40000 dst=172.18.0.9 dport=443 "
             "authority=www.allowed.test\n"
             "tls src=fd00:10:244:1::5 sport=40001 dst=fc00::9 dport=443 "
             "authority=www.allowed.test\n")
  lines = kp.haproxy_lines(run)
  assert len(lines) == 2
  assert kp.seen(lines, "10.244.1.5", "172.18.0.9", "www.allowed.test")
  assert kp.seen(lines, "fd00:10:244:1::5", "fc00::9", "www.allowed.test")
  assert not kp.seen(lines, "10.244.1.5", "172.18.0.9", "evil.allowed.test")
  assert run.asked[0][:3] == ("logs", "-n", kp.PROXY_NS)

def test_the_network_policy_admits_dns_and_the_first_web_server():
  np = kp.egress_policy({"l7-web": ("172.18.0.9", "fc00::9"),
                         "l7-web2": ("172.18.0.10", "fc00::a")})
  to = np["spec"]["egress"][1]["to"]
  cidrs = [b["ipBlock"]["cidr"] for b in to]
  assert cidrs == ["172.18.0.9/32", "fc00::9/128"]
  assert {p["port"] for p in np["spec"]["egress"][0]["ports"]} == {53}
