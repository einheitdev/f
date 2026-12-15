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

def _checked(text):
  doc = kp.with_policy(text)
  c = firewall.check(firewall.FirewallPolicy(doc["metadata"]["name"],
                                             doc["spec"]))
  assert c.ok, firewall.format_check(c)
  return c.embedded

def test_the_policies_by_name_and_by_destination_pass_the_agents_check():
  by_name = _checked(kp.POLICY_BY_NAME)
  assert "tls.sni ends_with" in by_name.proxies()[0].emitted
  by_dst = _checked(kp.policy_by_destination("172.18.0.10", "fc00::a"))
  assert "pkt.dst_ip6 in [ fc00::a ]" in by_dst.proxies()[0].emitted
  v4 = kp.policy_by_destination("172.18.0.10", "")
  assert "dst_ip6" not in v4 and "pkt.dst_ip in [172.18.0.10]" in v4
  # The original stays as it was.
  assert kp.FIREWALL["spec"]["policy"] == kp.POLICY_TEXT

def test_the_fqdn_policy_and_the_network_policy_of_p11():
  assert kp.FQDN_TLS["spec"]["tls"] == {"requireSNIMatch": True}
  assert kp.FQDN_TLS["spec"]["podSelector"]["matchLabels"] == {
    "role": "plain"}
  to = kp.TO_SRV["spec"]["egress"][1]["to"][0]["podSelector"]
  assert to == {"matchLabels": {"role": "server"}}

def test_the_onward_count_is_read_per_node(monkeypatch):
  pods = {"n1": {"metadata": {"name": "f-a"}},
          "n2": {"metadata": {"name": "f-b"}}}
  monkeypatch.setattr(kp.l7, "f_pods", lambda run: pods)
  out = {"f-a": {"terminated": {"onward": 3}}, "f-b": {}}
  monkeypatch.setattr(kp.l7, "fd_l7", lambda run, pod: out[pod])
  assert kp.onward(None) == {"n1": 3, "n2": 0}

def test_p12_and_p13s_objects():
  ing = kp.SRV_IN["spec"]["ingress"][0]
  assert ing["from"] == [{"podSelector": {"matchLabels": {"role": "tls"}}}]
  assert kp.SRV_IN["spec"]["podSelector"]["matchLabels"] == {
    "role": "server"}
  pod = kp.peer_pod("n2", "img:x")
  assert pod["spec"]["hostNetwork"] is True
  assert pod["spec"]["nodeName"] == "n2"
  assert pod["spec"]["containers"][0]["command"][-1] == kp.PEER_SERVER
  compile(kp.PEER_SERVER, "peer_server", "exec")
  compile(kp.PEER_CLIENT, "peer_client", "exec")
  assert "print('GOT'" in kp.PEER_CLIENT
  assert "hashlib.sha256(hello)" not in kp.PEER_CLIENT.split("sendall")[-1]

class _Nodes:
  def kj(self, *argv):
    assert argv[:2] == ("get", "node")
    return {"status": {"addresses": [
      {"type": "Hostname", "address": "n2"},
      {"type": "InternalIP", "address": "172.18.0.3"},
      {"type": "InternalIP", "address": "fc00:f853:ccd:e793::3"}]}}

def test_a_nodes_addresses_by_family():
  assert kp.node_addresses(_Nodes(), "n2") == {
    4: "172.18.0.3", 6: "fc00:f853:ccd:e793::3"}

def test_p11s_network_policy_admits_the_second_web_server():
  doc = kp.to_srv(("172.18.0.10", "fc00::a"))
  cidrs = [t["ipBlock"]["cidr"] for t in doc["spec"]["egress"][1]["to"]
           if "ipBlock" in t]
  assert cidrs == ["172.18.0.10/32", "fc00::a/128"]
  assert kp.TO_SRV["spec"]["egress"][1]["to"] == [
    {"podSelector": {"matchLabels": {"role": "server"}}}]
  assert len(kp.to_srv(("172.18.0.10", ""))["spec"]["egress"][1]["to"]) == 2

def test_p14s_unused_addresses_are_the_ranges_250th():
  assert kp.unused_of(["10.244.1.0/24", "fd00:10:244:1::/64"]) == {
    4: "10.244.1.250", 6: "fd00:10:244:1::fa"}
  assert kp.unused_of([]) == {}

def test_the_accepted_count_is_read_per_node(monkeypatch):
  pods = {"n1": {"metadata": {"name": "f-a"}},
          "n2": {"metadata": {"name": "f-b"}}}
  monkeypatch.setattr(kp.l7, "f_pods", lambda run: pods)
  out = {"f-a": {"terminated": {"accepted": 5}}, "f-b": {}}
  monkeypatch.setattr(kp.l7, "fd_l7", lambda run, pod: out[pod])
  assert kp.accepted(None) == {"n1": 5, "n2": 0}
