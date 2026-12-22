"""The warning for an `allow` above a source NAT that names no destination.

0.17.0's firstboot wrote a gateway LAN's management rules by port alone
(`allow if pkt.proto == tcp and pkt.dst_port == 443`, and 22) above
`masquerade`. `allow` hands a packet to the kernel untranslated, so every
LAN connection to those ports anywhere left with a private source and got
no answer. The compiler now says so. These tests pin the warning on that
policy, verbatim, and every shape it must stay quiet on: a warning that
fires on correct policy is one people learn to ignore.

The firstboot that writes the fixed rules is checked against the warning
in `deploy/tests/test_firstboot.py`, by running its generator.
"""
from pathlib import Path

from click.testing import CliRunner

from fwl import analyzer, ast, cli, nat_bypass, parser
from fwl.errors import Span

DATA = Path(__file__).resolve().parent / "data"

MARK = "names no destination"


def _warnings(src: str) -> list:
  """The NAT-bypass warnings the analyzer gives `src`."""
  program = analyzer.analyze(parser.parse(src))
  return [w for w in program.warnings if MARK in w.message]


def _lan(*rules: str, nat: str = "masquerade") -> str:
  """A gateway: `rules` in the LAN's block, above `nat`."""
  body = "\n".join(rules)
  return (
    "zone wan = [wan0]\nzone lan = [lan0]\n\n"
    f"@xdp(lan)\n{body}\n{nat}\nredirect to wan\ndefault drop\n\n"
    "@xdp(wan)\nredirect to lan\n"
  )


def _lines(src: str) -> list[int]:
  return [w.span.line for w in _warnings(src)]


def test_the_0170_firstboot_gateway_warns_on_its_management_ports():
  """The policy 0.17.0 wrote for a gateway, exactly as it wrote it."""
  src = (DATA / "firstboot_0170_gateway.fw").read_text()
  lines = src.splitlines()
  masq = lines.index("masquerade") + 1
  warned = _warnings(src)
  assert [lines[w.span.line - 1] for w in warned] == [
    "allow if pkt.proto == tcp and pkt.dst_port == 22",
    "allow if pkt.proto == tcp and pkt.dst_port == 443",
  ]
  for w in warned:
    assert f"`masquerade` at line {masq}" in w.message
    assert "connections this matches to other hosts leave " \
      "untranslated" in w.message
    assert "add `and pkt.to_box` (or `and pkt.dst_ip == <this box's " \
      "address in lan>`)" in w.message
    assert w.format().startswith(f"warning: {w.span.line}:1: ")


def test_it_is_a_warning_and_the_policy_still_compiles(tmp_path):
  """Boxes already provisioned keep loading what they have."""
  src = tmp_path / "rules.fw"
  src.write_text((DATA / "firstboot_0170_gateway.fw").read_text())
  result = CliRunner().invoke(cli.main, ["check", str(src)])
  assert result.exit_code == 0, result.output
  assert result.output.count(MARK) == 2


def test_bound_to_the_box_it_is_quiet():
  """Bound to the box's address, as firstboot wrote it before
  `pkt.to_box`."""
  assert _lines(_lan(
    "allow if pkt.proto == udp and pkt.dst_port == 67",
    "allow if pkt.dst_ip == 10.10.0.1",
    "allow if pkt.dst_ip == 10.10.0.1 and pkt.proto == tcp "
    "and pkt.dst_port == 22",
    "allow if pkt.dst_ip == 10.10.0.1 and pkt.proto == tcp "
    "and pkt.dst_port == 443")) == []


def test_to_the_box_it_is_quiet():
  """What firstboot writes now, and what the upgrade rewrites 0.17.0's
  lines to: `pkt.to_box` names the box's own addresses."""
  assert _lines(_lan(
    "allow if pkt.proto == udp and pkt.dst_port == 67",
    "allow if pkt.to_box",
    "allow if pkt.to_box and pkt.proto == tcp and pkt.dst_port == 22",
    "allow if pkt.proto == tcp and pkt.dst_port == 443 and pkt.to_box",
    "allow if pkt.proto == udp and (pkt.to_box or "
    "pkt.dst_ip == 10.10.0.9)")) == []


def test_not_to_the_box_names_nothing():
  """`not pkt.to_box` is every address but the box's, and `pkt.to_box`
  on one branch of an `or` leaves the other open."""
  src = _lan(
    "allow if not pkt.to_box and pkt.proto == tcp",
    "allow if pkt.to_box or pkt.proto == icmp")
  assert _lines(src) == [5, 6]


def test_a_masquerade_to_the_box_alone_does_not_bound_the_check():
  """A source NAT for the box's addresses is not the forwarded
  traffic's, as one for a named address is not."""
  src = _lan("allow if pkt.proto == tcp",
             nat="masquerade if pkt.to_box\nmasquerade")
  warned = _warnings(src)
  assert [w.span.line for w in warned] == [5]
  assert "`masquerade` at line 7" in warned[0].message


def test_any_positive_destination_test_names_one():
  assert _lines(_lan(
    "allow if pkt.dst_ip in 10.10.0.0/24 and pkt.proto == icmp",
    "allow if pkt.dst_ip in [10.10.0.1, 10.10.0.2] and pkt.proto == tcp",
    "allow if pkt.proto == tcp and (pkt.dst_ip == 10.10.0.1 "
    "or pkt.dst_ip == 10.10.0.2)")) == []


def test_a_destination_on_one_branch_alone_does_not():
  """`or` needs one on every branch; `not` and `!=` name nothing."""
  src = _lan(
    "allow if pkt.dst_ip == 10.10.0.1 or pkt.proto == icmp",
    "allow if not pkt.dst_ip == 10.10.0.1",
    "allow if pkt.dst_ip != 10.10.0.1")
  assert _lines(src) == [5, 6, 7]


def test_conntrack_without_new_is_quiet():
  """A rule no flow's first packet meets takes no connection out."""
  assert _lines(_lan(
    "allow if conntrack(pkt).state in [established, related]",
    "allow if conntrack(pkt).state == established",
    "allow if conntrack(pkt).state == related and pkt.proto == icmp",
    "drop if pkt.src_ip6 in ::/0")) == []


def test_conntrack_that_admits_new_or_invalid_warns():
  """`invalid` too: a translated connection's conntrack entry is its
  translated tuple, so its client's later TCP segments read `invalid`
  on the way out."""
  src = _lan(
    "allow if conntrack(pkt).state == new and pkt.proto == tcp "
    "and pkt.dst_port == 443",
    "allow if conntrack(pkt).state in [new, established]",
    "allow if conntrack(pkt).state != established",
    "allow if conntrack(pkt).state == invalid",
    "allow if conntrack(pkt).state != new",
    "drop if pkt.src_ip6 in ::/0")
  assert _lines(src) == [5, 6, 7, 8, 9]


def test_dhcp_by_port_is_quiet_and_other_ports_are_not():
  """DHCP is the box's on its own link; the spec's gateway writes it."""
  src = _lan(
    "allow if pkt.proto == udp and pkt.dst_port == 67",
    "allow if pkt.proto == udp and pkt.dst_port in [67, 68]",
    "allow if pkt.proto == udp and pkt.dst_port in [67, 53]",
    "allow if pkt.proto == udp and pkt.dst_port == 53")
  assert _lines(src) == [7, 8]


def test_an_ipv6_only_rule_is_quiet():
  """The XDP NAT translates IPv4 only: IPv6 is never its to take."""
  assert _lines(_lan(
    "allow if pkt.src_ip6 in fe80::/10",
    "allow if pkt.proto == icmp6",
    "allow if pkt.proto == icmp6 and pkt.icmp6.type == 135")) == []


def test_an_unconditional_allow_warns():
  assert _lines(_lan("allow")) == [5]


def test_below_the_masquerade_it_is_quiet():
  src = (
    "zone wan = [wan0]\nzone lan = [lan0]\n\n@xdp(lan)\n"
    "masquerade\nallow if pkt.proto == tcp and pkt.dst_port == 443\n"
    "redirect to wan\n\n@xdp(wan)\nredirect to lan\n")
  assert _lines(src) == []


def test_a_block_without_source_nat_is_quiet():
  """A router that forwards untranslated means to."""
  src = (
    "zone wan = [wan0]\nzone lan = [lan0]\n\n@xdp(lan)\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 443\n"
    "redirect to wan\n\n@xdp(wan)\n"
    "allow if pkt.proto == tcp and pkt.dst_port == 22\n"
    "redirect to lan\n")
  assert _lines(src) == []


def test_snat_counts_and_is_named():
  warned = _warnings(_lan("allow if pkt.proto == icmp",
                          nat="snat to 203.0.113.1"))
  assert [w.span.line for w in warned] == [5]
  assert "`snat` at line 6" in warned[0].message
  assert "reaches the snat" in warned[0].message


def test_a_conditional_masquerade_counts():
  src = _lan("allow if pkt.proto == tcp and pkt.dst_port == 443",
             nat="masquerade if pkt.src_ip in 10.10.0.0/24")
  assert _lines(src) == [5]


def test_a_hairpin_snat_bound_to_an_address_does_not():
  """A source NAT for one destination is not the forwarded traffic's."""
  src = (
    "zone wan = [wan0]\nzone dmz = [dmz0]\n\n@xdp(dmz)\n"
    "allow if pkt.proto == icmp\n"
    "dnat to 10.0.2.5:443 if pkt.proto == tcp "
    "and pkt.dst_ip == 203.0.113.1 and pkt.dst_port == 443\n"
    "snat to 10.0.2.1 if pkt.proto == tcp "
    "and pkt.dst_ip == 203.0.113.1 and pkt.dst_port == 443\n"
    "redirect to dmz if pkt.dst_ip in [203.0.113.1/32, 10.0.2.0/24]\n"
    "redirect to wan\n\n@xdp(wan)\nredirect to dmz\n")
  assert _lines(src) == []


def test_only_the_first_source_nat_bounds_the_check():
  """An allow between two NATs is below the first, which translated."""
  src = _lan("masquerade if pkt.src_ip in 10.10.0.0/24",
             "allow if pkt.proto == tcp and pkt.dst_port == 443")
  assert _lines(src) == []


def test_each_rule_is_said_once():
  src = _lan("allow if pkt.proto == tcp and pkt.dst_port == 22",
             "allow if pkt.proto == tcp and pkt.dst_port == 443")
  assert _lines(src) == [5, 6]


def _rule(action, cond=None, line=1):
  return ast.Rule(action=action, condition=cond, modifier=None,
                  span=Span(line=line, column=1))


def _program(kind: str) -> ast.Program:
  """A block of `kind` with `allow` above `masquerade`, by hand.

  The analyzer refuses NAT in a tc block before this pass runs, so the
  hook gate can only be reached with an AST built directly.
  """
  zp = ast.ZoneProgram(
    hook=ast.Hook(interface="pods", span=Span(line=1, column=1),
                  kind=kind),
    rules=[_rule(ast.Action.ALLOW, line=2),
           _rule(ast.Action.MASQUERADE, line=3)])
  return ast.Program(programs=[zp])


def test_tc_blocks_are_not_checked():
  for kind in ast.TC_HOOKS:
    program = _program(kind)
    nat_bypass.warn(program)
    assert program.warnings == []
  program = _program(ast.HOOK_XDP)
  nat_bypass.warn(program)
  assert [w.span.line for w in program.warnings] == [2]


def test_a_policy_directory_names_the_file_and_its_line(tmp_path):
  """`line N` in the message is the zone file's line, as the prefix."""
  (tmp_path / "zones").mkdir()
  (tmp_path / "main.fw").write_text(
    "zone lan = [lan0]\nzone wan = [wan0]\n")
  (tmp_path / "zones" / "lan.fw").write_text(
    "@xdp(lan)\nallow if pkt.proto == tcp and pkt.dst_port == 443\n"
    "masquerade\nredirect to wan\n")
  (tmp_path / "zones" / "wan.fw").write_text("@xdp(wan)\nredirect to lan\n")
  result = CliRunner().invoke(cli.main, ["check", str(tmp_path)])
  assert result.exit_code == 0, result.output
  assert "warning: zones/lan.fw:2:1: this `allow` stands above the " \
    "`masquerade` at line 3 of zones/lan.fw" in result.output
