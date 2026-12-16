"""`fwl interpret --sni`: what a held connection's name changes
(`LAYER7_REDESIGN.md` § 7, `explain`; `fwl/fwl/l7_explain.py`).

The answer must be the interpreter's own: the decision a name gets here
is `interpreter.l7_decide`'s, which the oracles hold f-l7 to. The cases
that would pass with the feature absent are named as such.
"""
from __future__ import annotations

import json

from click.testing import CliRunner

from fwl import cli
from fwl import l7_explain

POLICY = """\
table blocked_names {
  kind = fqdn
  max = 1000
  source = "/var/lib/f/tables/blocked_names.txt"
  writable = true
}

zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
allow if conntrack(pkt).state in [established, related] and not l7
drop if pkt.src_ip == 192.168.1.66
masquerade
drop if pkt.dst_port == 443 and tls.sni in blocked_names
drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"
reject if pkt.dst_port == 80 and http.host == "bad.example"
drop if pkt.proto == udp and pkt.dst_port == 443
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""


def _case(tmp_path, src="192.168.1.20", dport=443):
  case = {
    "name": "explain",
    "ingress_zone": "lan",
    "test_packet": {"builder": (
      f'tcp(src_ip="{src}", dst_ip="203.0.113.9", src_port=40000, '
      f'dst_port={dport}, syn=true)')},
    "expected": {"bpf_action": "allow"},
    "table_data": {"blocked_names": ["*.facebook.com=1"]},
  }
  path = tmp_path / "case.pkt"
  path.write_text(json.dumps(case), encoding="utf-8")
  return path


def _run(tmp_path, *args, src="192.168.1.20", dport=443, policy=POLICY):
  fw = tmp_path / "rules.fw"
  fw.write_text(policy, encoding="utf-8")
  result = CliRunner().invoke(
    cli.main, ["interpret", str(fw), str(_case(tmp_path, src, dport)),
               *args])
  assert result.exit_code == 0, result.output
  lines = result.output.strip().splitlines()
  l7 = None
  for line in lines[1:]:
    if line.startswith("l7: "):
      l7 = json.loads(line[4:])
  return lines[0], l7


def test_held_without_a_name_lists_what_the_name_decides(tmp_path):
  first, l7 = _run(tmp_path)
  # The SYN's own verdict stays the first line: nothing was decided.
  assert first.startswith("XDP_REDIRECT")
  assert l7["held"] and l7["decision"] is None
  assert [d["line"] for d in l7["depends"]] == [15, 16]
  assert l7["depends"][1]["statement"] == (
    'drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"')
  # The HTTP rule's ports are not this packet's: it does not depend.
  assert all(d["line"] != 17 for d in l7["depends"])
  assert l7["otherwise"]["statement"] == "redirect to wan"
  assert l7["fail"] == "closed"


def test_a_name_decides_by_its_rule(tmp_path):
  first, l7 = _run(tmp_path, "--sni", "WWW.TikTok.com.")
  assert first == ("XDP_DROP (zone lan, rule 4 at line 16: drop; decided "
                   "by f-l7 by name)")
  assert l7["decision"]["verdict"] == "deny"
  assert l7["facts"]["sni"] == "www.tiktok.com"


def test_a_table_entry_decides(tmp_path):
  first, l7 = _run(tmp_path, "--sni", "m.facebook.com")
  assert "rule 3 at line 15" in first
  assert l7["decision"]["line"] == 15


def test_another_name_is_allowed_by_the_rule_after(tmp_path):
  # With the name rules absent this would be the same answer; the two
  # cases above are the ones that exist only with them.
  first, l7 = _run(tmp_path, "--sni", "www.example.org")
  assert first.startswith("XDP_REDIRECT (zone lan, rule 7 at line 19")
  assert l7["decision"]["verdict"] == "allow"


def test_the_host_of_an_http_request(tmp_path):
  first, l7 = _run(tmp_path, "--host", "bad.example", dport=80)
  assert "rule 5 at line 17: reject" in first
  assert first.startswith("XDP_DROP")
  assert l7["decision"]["action"] == "reject"
  first, _ = _run(tmp_path, "--host", "good.example", dport=80)
  assert first.startswith("XDP_REDIRECT")


def test_an_ech_public_name_is_said(tmp_path):
  _, l7 = _run(tmp_path, "--sni", "cloudflare-ech.com", "--ech")
  assert l7["ech_public"] is True
  assert l7["facts"]["ech"] == "present"
  _, l7 = _run(tmp_path, "--sni", "www.example.org", "--ech")
  assert l7["ech_public"] is False


def test_a_port_nothing_holds_says_so(tmp_path):
  first, l7 = _run(tmp_path, dport=22)
  assert l7 is None
  first, l7 = _run(tmp_path, "--sni", "www.tiktok.com", dport=22)
  assert l7 == {"held": False}
  assert first.startswith("XDP_REDIRECT")


def test_a_packet_decided_above_the_park_is_not_held(tmp_path):
  first, l7 = _run(tmp_path, "--sni", "www.example.org",
                   src="192.168.1.66")
  assert first.startswith("XDP_DROP (zone lan, rule 1 at line 13")
  assert l7 == {"held": False}


def test_a_policy_without_name_rules_has_no_l7_line(tmp_path):
  plain = POLICY.replace(
    'drop if pkt.dst_port == 443 and tls.sni in blocked_names\n', "")
  plain = plain.replace(
    'drop if pkt.dst_port == 443 and tls.sni ends_with ".tiktok.com"\n',
    "")
  plain = plain.replace(
    'reject if pkt.dst_port == 80 and http.host == "bad.example"\n', "")
  plain = plain.replace(" and not l7", "")
  first, l7 = _run(tmp_path, policy=plain)
  assert l7 is None
  assert first.startswith("XDP_REDIRECT")


def test_facts_of_what_a_client_sends():
  assert l7_explain.facts() is None
  f = l7_explain.facts(sni="A.Example.")
  assert f.tls_present and f.sni == "a.example" and f.ech == "none"
  f = l7_explain.facts(alpn=("h2",), ech=True)
  assert f.tls_present and f.sni is None and f.alpn == ("h2",)
  f = l7_explain.facts(host="Shop.Example")
  assert f.http_present and f.host == "shop.example"


PROXY_POLICY = """\
upstream squid { address = 10.0.2.5 port = 3128 }
zone lan = [lan0]
zone wan = [wan0]

@xdp(lan)
masquerade
drop if pkt.src_ip == 192.168.1.66
proxy to squid if pkt.dst_port == 80 and http.host ends_with ".proxied"
redirect to wan

@xdp(wan)
redirect to lan if conntrack(pkt).state in [established, related]
drop
"""


def test_a_name_a_proxy_takes_is_handed_to_it(tmp_path):
  first, l7 = _run(tmp_path, "--host", "www.proxied", dport=80,
                   policy=PROXY_POLICY)
  assert first.startswith("proxy (zone lan, rule 2 at line 8")
  assert "handed to the proxy squid with a PROXY v2 header" in first
  assert l7["terminated"] is True
  assert l7["decision"]["verdict"] == "proxy"
  assert l7["decision"]["upstream"] == "squid"


def test_on_a_terminated_port_an_allow_is_connected_onward(tmp_path):
  first, l7 = _run(tmp_path, "--host", "www.example", dport=80,
                   policy=PROXY_POLICY)
  assert l7["terminated"] and l7["decision"]["verdict"] == "allow"
  assert "connected onward by fwd" in first


def test_without_a_name_the_proxy_is_among_what_it_decides(tmp_path):
  _, l7 = _run(tmp_path, dport=80, policy=PROXY_POLICY)
  assert l7["terminated"] is True and l7["decision"] is None
  assert [d.get("upstream") for d in l7["depends"]] == ["squid"]
  assert l7["otherwise"]["action"] == "redirect"


TRANSPARENT_POLICY = PROXY_POLICY.replace(
  "upstream squid { address = 10.0.2.5 port = 3128 }",
  "upstream squid {\n  address = 10.0.2.5 # the DMZ\n  port = 3129\n"
  "  mode = transparent\n}").replace(
    'proxy to squid if pkt.dst_port == 80 and http.host ends_with '
    '".proxied"',
    'proxy to squid if pkt.dst_port == 80 and pkt.src_ip in '
    '[192.168.1.0/24] and http.host ends_with ".proxied"')


def test_a_transparent_proxy_is_handed_it_from_the_client(tmp_path):
  first, l7 = _run(tmp_path, "--host", "www.proxied", dport=80,
                   policy=TRANSPARENT_POLICY)
  assert "handed to the proxy squid from the client's own address " \
    "(transparent)" in first
  assert l7["decision"]["mode"] == "transparent"


def test_upstream_mode_reads_the_declaration():
  assert l7_explain.upstream_mode(TRANSPARENT_POLICY, "squid") == \
    "transparent"
  assert l7_explain.upstream_mode(PROXY_POLICY, "squid") == "proxy_v2"
  assert l7_explain.upstream_mode(PROXY_POLICY, "nope") == "proxy_v2"
