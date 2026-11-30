"""The language telling the truth about conntrack's family coverage.

Conntrack tracks IPv6 only in a zone that parses IPv6. In any other an
IPv6 frame leaves `ct_state` at 0, which reads NEW, and nothing told
the person writing the policy, so

    allow if conntrack(pkt).state == established

reads as "admit return traffic" and delivers that on v4 and nothing on
v6. These tests pin both the warning and, just as importantly, when it
stays quiet: a diagnostic that fires on correct code is one people
learn to ignore.
"""
from fwl import analyzer, parser


def _warnings(src: str) -> list[str]:
  program = analyzer.analyze(parser.parse(src))
  return [w.message for w in program.warnings
          if "conntrack(pkt).state" in w.message]


def _zone(body: str) -> str:
  return f"zone lan = [eth0]\n\n@xdp(lan)\n{body}\n"


def test_a_stateful_rule_with_no_v6_story_is_named():
  w = _warnings(_zone(
    "allow if conntrack(pkt).state == established\ndrop"))
  assert len(w) == 1
  assert "tracks IPv6 only in a zone that parses" in w[0]


def test_it_is_said_once_per_zone_not_once_per_rule():
  """The property that makes this warning usable.

  An earlier version fired per rule unless the rule named an IPv4
  field, and lit up 458 of the 466 conntrack cases in the corpus --
  because naming a v4 field in an idiomatic stateful rule is
  unnatural, so almost every correct use tripped it. One fact about
  the program is stated once.
  """
  w = _warnings(_zone(
    "allow if conntrack(pkt).state == established\n"
    "allow if conntrack(pkt).state == related\n"
    "drop if conntrack(pkt).state == invalid\n"
    "drop"))
  assert len(w) == 1
  assert "3 rules" in w[0]


def test_a_policy_that_handles_v6_is_not_nagged():
  """An author who names a v6 field has thought about the family."""
  w = _warnings(_zone(
    "allow if conntrack(pkt).state == established\n"
    "drop if pkt.src_ip6 in 2001:db8::/32\n"
    "drop"))
  assert w == []


def test_a_policy_without_conntrack_says_nothing():
  w = _warnings(_zone("allow if pkt.proto == tcp\ndrop"))
  assert w == []


def test_a_v6_only_rule_testing_conntrack_is_no_longer_dead_code():
  """A conntrack test on IPv6 in a zone that parses IPv6 works now.

  It used to be named as dead code: ct_state was always NEW on IPv6.
  Such a zone tracks IPv6 in `conntrack6`, so the rule means what it
  says and nothing is said about it.
  """
  w = _warnings(_zone(
    "allow if conntrack(pkt).state == established "
    "and pkt.src_ip6 in 2001:db8::/32\n"
    "drop"))
  assert w == []


def test_the_warning_never_stops_a_compile():
  """It names a legal construct, so the program still analyzes."""
  program = analyzer.analyze(parser.parse(_zone(
    "allow if conntrack(pkt).state == established\ndrop")))
  assert program.warnings
  assert program.programs
