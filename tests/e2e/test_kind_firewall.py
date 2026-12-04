"""kind_firewall.py's pure parts: the page's policy, the probes, the
bans."""

import pathlib
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import kind_firewall as fw  # noqa: E402

def test_ssh_guard_is_read_from_the_page():
  text = fw.doc_policy(fw.DOC.read_text(), "ssh-guard")
  assert text.startswith("apiVersion: f.einheit.dev/v1alpha1\n")
  assert "kind: FirewallPolicy" in text
  assert "allow if conntrack(pkt).state in [established, related]" in text
  assert "rate_limit(3, per=src_ip)" in text

def test_a_policy_the_page_does_not_define_is_an_error():
  with pytest.raises(ValueError):
    fw.doc_policy("```yaml\nmetadata:\n  name: other\n```\n", "ssh-guard")

def test_probe_output_parses_by_label():
  text = ("locked-via-cp refused TimeoutError\n"
          "open-via-cp answered -\nnoise\n")
  assert fw.parse_probes(text) == {
    "locked-via-cp": ("refused", "TimeoutError"),
    "open-via-cp": ("answered", "-")}

def test_every_round_must_agree():
  tries = [{"a": ("refused", "TimeoutError"), "b": ("answered", "-")},
           {"a": ("answered", "-"), "b": ("answered", "-")}]
  assert not fw.all_refused(tries, ["a"])
  assert fw.all_answered(tries, ["b"])
  assert not fw.all_answered(tries, ["missing"])
  assert fw.outcome(tries, "a") == [("answered", "-"),
                                    ("refused", "TimeoutError")]

def test_burst_output_parses_in_order():
  text = "1 ok\n2 ok\n3 refused TimeoutError\nerror: x\n"
  assert fw.parse_burst(text) == [True, True, False]

@pytest.mark.parametrize("burst, want", [
  ([True] * 3 + [False] * 5, True),
  ([True] * 4 + [False] * 4, True),
  ([True] * 5 + [False] * 3, False),
  ([True] * 8, False),
  ([False] * 8, False),
  ([True, True, False, True, False], False),
  ([], False),
])
def test_banned_means_cut_off_within_the_budget(burst, want):
  assert fw.banned(burst) is want

def test_the_bypass_services_are_on_the_worker():
  class Args:
    name = "c"
    python_image = "python:3"
  docs = fw.services(Args)
  pods = [d for d in docs if d["kind"] == "Pod"]
  assert {p["spec"]["nodeName"] for p in pods} == {"c-worker"}
  policy = next(d for d in docs if d["kind"] == "NetworkPolicy")
  assert policy["spec"] == {"podSelector": {"matchLabels": {
    "app": "locked"}}, "policyTypes": ["Ingress"]}
