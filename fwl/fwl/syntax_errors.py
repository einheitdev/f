"""Lark's parse errors, said in FWL's words.

Lark reports a syntax error as the token it did not expect and the
terminal names it would have taken (`Expected one of: * SNAT * DEF *
$END * __ANON_0 ...`), which names the grammar's internals rather than
anything a policy author wrote. `describe` turns one into a sentence:
what was found, and what may stand there, grouped and in the words of
the language. A declaration after the first block, the commonest
misplacement, gets a sentence of its own that says where it must go.
"""
from __future__ import annotations
import difflib
import re

from lark.exceptions import (
  UnexpectedCharacters, UnexpectedEOF, UnexpectedInput, UnexpectedToken
)

# Declarations that belong in front of every block (`program :
# top_decl* function_def* xdp_block+` in grammar.lark).
_DECLARATIONS = {"ZONE": "zone", "ENDPOINTS": "endpoints",
                 "TABLE": "table"}

# The start of a block: `@xdp(...)`, `@tc_ingress(...)`, `@tc_egress(...)`.
_BLOCK_START = re.compile(r"^\s*@(xdp|tc_ingress|tc_egress)\b")

# A dotted field as written in a rule: `pkt.dport`, `pkt.tcp.sin`.
_FIELD_TEXT = re.compile(r"(?:pkt|flow)\.[A-Za-z0-9_.]*[A-Za-z0-9_]")

# The actions a rule may start with; when several of them are expected
# they are said once, as "a rule".
_ACTIONS = ("ALLOW", "DROP", "REJECT", "COUNT", "LOG", "REDIRECT",
            "MASQUERADE", "SNAT", "DNAT", "CHAIN", "REMEMBER", "OBSERVE")

# Terminals as a reader would name them. Anything not here is named by
# its literal text when it has one, else by its name in lower case.
_WORDS = {
  "$END": "the end of the file",
  "_NL": "the end of the line",
  "__ANON_0": "a new `@xdp(...)` block",
  "TC_HOOK": "a new `@tc_ingress(...)` / `@tc_egress(...)` block",
  "DEF": "`def`",
  "ZONE": "`zone`",
  "ENDPOINTS": "`endpoints`",
  "TABLE": "`table`",
  "ICMP_FIELD": "an ICMP field (pkt.icmp.type, pkt.icmp.code)",
  "ICMP6_FIELD": "an ICMPv6 field (pkt.icmp6.type, pkt.icmp6.code)",
  "ENDPOINT_FIELD": "pkt.endpoint",
  "ZONE_FIELD": "pkt.zone",
  "TO_BOX_FIELD": "pkt.to_box",
  "CGROUP_FIELD": "pkt.cgroup",
  "VLAN_FIELD": "a VLAN field (pkt.vlan_id, pkt.vlan_priority)",
  "TTL_FIELD": "pkt.ttl",
  "FLOW_FIELD": "flow.ttl",
  "IDENT": "ident(...)",
  "RATE_LIMIT": "rate_limit(...)",
  "DEFAULT": "`default`",
  "IF": "`if`",
  "LIMITED": "`limited by`",
  "IDENTIFIER": "a name",
  "INTEGER": "a number",
  "IPV4": "an IPv4 address",
  "IPV6": "an IPv6 address",
  "CIDR": "an IPv4 prefix",
  "IPV6_CIDR": "an IPv6 prefix",
  "STRING": "a quoted string",
  "PROTO_KEYWORD": "a protocol (tcp, udp, icmp, icmp6)",
  "CT_STATE_KEYWORD": "a conntrack state (new, established, related, "
                      "invalid)",
  "PORT_FIELD": "a port field (pkt.src_port, pkt.dst_port)",
  "IP_FIELD": "an address field (pkt.src_ip, pkt.dst_ip)",
  "IP6_FIELD": "an IPv6 address field (pkt.src_ip6, pkt.dst_ip6)",
  "PROTO_FIELD": "pkt.proto",
  "TCP_FLAG_FIELD": "a TCP flag (pkt.tcp.syn, ...)",
  "CT_STATE_FIELD": "conntrack(pkt).state",
  "NOT": "`not`",
  "LPAR": "`(`",
  "RPAR": "`)`",
  "LSQB": "`[`",
  "RSQB": "`]`",
  "LBRACE": "`{`",
  "RBRACE": "`}`",
  "COMMA": "`,`",
  "EQUAL": "`=`",
  "EQ": "`==`",
  "NEQ": "`!=`",
}

# More than this many alternatives and the list stops helping.
_MAX_ALTERNATIVES = 8

# Where an alternative is said: what a rule or a unit is made of first,
# then everything else alphabetically, the end of the file last.
_FIRST = ("DEFAULT", "IF", "LIMITED", "__ANON_0", "TC_HOOK", "DEF",
          "ZONE", "ENDPOINTS", "TABLE")

def _order(name: str) -> tuple:
  """Sort key for the expected alternatives."""
  if name == "$END":
    return (2, 0, name)
  if name in _FIRST:
    return (0, _FIRST.index(name), name)
  return (1, 0, name)

def known_fields(terminals) -> list[str]:
  """Every `pkt.` / `flow.` field the grammar's terminals spell out."""
  out = set()
  for t in terminals:
    if t.name.endswith("_FIELD"):
      text = t.pattern.value.replace("\\", "")
      out.update(_FIELD_TEXT.findall(text))
  return sorted(out)

def _unknown_field(line: str, column: int,
                   fields: list[str]) -> str | None:
  """`pkt.dport` is not a field: the sentence, or None when the text at
  `column` (1-based) is not a dotted field or is a known one."""
  m = _FIELD_TEXT.match(line, column - 1)
  if not m or not fields or m.group(0) in fields:
    return None
  close = difflib.get_close_matches(m.group(0), fields, n=2)
  hint = (" (did you mean " + " or ".join(f"`{c}`" for c in close)
          + "?)") if close else ""
  return (f"`{m.group(0)}` is not a field{hint}. The fields are listed "
          f"in FWL_V04_SPEC.md")

def _first_block_line(lines: list[str], before: int) -> int | None:
  """The 1-based line of the first block start above line `before`."""
  for i, line in enumerate(lines[:before - 1], 1):
    if _BLOCK_START.match(line):
      return i
  return None

def _word(name: str, literal: str | None) -> str:
  """One expected terminal, as a reader would name it."""
  if name in _WORDS:
    return _WORDS[name]
  if literal:
    return f"`{literal}`"
  return name.lower().replace("_", " ").strip()

def expected_words(expected, literal_of=lambda name: None) -> list[str]:
  """The alternatives Lark expected, grouped and in FWL's words.

  `literal_of(name)` is the literal text of a terminal, or None for a
  pattern; the parser passes its own lookup.
  """
  names = set(expected)
  out = []
  actions = [a for a in _ACTIONS if a in names]
  if len(actions) >= 3:
    shown = ", ".join(a.lower() for a in actions[:4])
    out.append(f"a rule ({shown}, ...)")
    names -= set(_ACTIONS)
  # Grammar-internal terminals with no reader-facing name.
  names = {n for n in names if not n.startswith("__ANON_") or
           n in _WORDS}
  for name in sorted(names, key=_order):
    word = _word(name, literal_of(name))
    if word not in out:
      out.append(word)
  return out

def _join(words: list[str]) -> str:
  """`a`, `a or b`, `a, b or c`; cut short past _MAX_ALTERNATIVES."""
  if len(words) > _MAX_ALTERNATIVES:
    words = words[:_MAX_ALTERNATIVES - 1] + ["..."]
    return ", ".join(words)
  if len(words) <= 1:
    return "".join(words)
  return ", ".join(words[:-1]) + " or " + words[-1]

def describe(exc: UnexpectedInput, source: str,
             literal_of=lambda name: None, fields=()) -> str:
  """A Lark parse error as one sentence (without the line:column,
  which the caller's span carries). `fields` are the known field
  names (`known_fields`), for a misspelt one."""
  lines = source.split("\n")
  line = lines[exc.line - 1] if 0 < exc.line <= len(lines) else ""
  if isinstance(exc, UnexpectedToken):
    token = exc.token
    if token.type == "$END":
      found = "the file ends"
    else:
      found = f"unexpected `{token}`"
    if token.type in _DECLARATIONS:
      block = _first_block_line(lines, exc.line)
      if block is not None:
        text = lines[exc.line - 1].strip()
        return (
          f"{_DECLARATIONS[token.type]} declarations must come before "
          f"the first block: move `{text}` above line {block} "
          f"(`{lines[block - 1].strip()}`)")
    if token.type in _ACTIONS + ("DEFAULT",) and _first_block_line(
        lines, exc.line + 1) is None:
      return (
        f"unexpected `{token}`: a rule belongs in a block. Start one "
        f"above it with `@xdp(<zone or interface>)`")
    unknown = _unknown_field(line, exc.column, list(fields))
    if unknown:
      return unknown
    words = expected_words(exc.expected, literal_of)
    if not words:
      return found
    if token.type == "$END":
      return f"{found} here; expected {_join(words)}"
    return f"{found}; expected {_join(words)}"
  if isinstance(exc, UnexpectedCharacters):
    return f"unexpected character `{exc.char}`"
  if isinstance(exc, UnexpectedEOF):
    return "the file ends in the middle of a statement"
  return str(exc)
